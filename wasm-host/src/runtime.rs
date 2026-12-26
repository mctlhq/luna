//! Loads one guest module and runs it with hard limits.
//!
//! Every call gets a fresh store and instance, so nothing survives between
//! clients. Fuel is handed out in slices: between slices the wall clock is
//! checked, so the deadline stops the interpreter itself and not only the
//! caller that waits for it.

use std::{fmt, sync::Arc, time::Instant};

use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use wasmi::{
    errors::{ErrorKind, InstantiationError, LimiterError, MemoryError, TableError},
    Caller, CompilationMode, Config, EnforcedLimits, Engine, Extern, ExternType, Instance, Linker,
    Memory, Module, ResourceLimiter, Store, TrapCode, TypedFunc, TypedResumableCall, ValType,
    WasmParams, WasmResults,
};

use crate::abi::{self, Manifest};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub module_bytes: usize,
    pub memory_bytes: usize,
    pub table_elements: usize,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub manifest_bytes: usize,
    pub fuel: u64,
    /// Fuel between two looks at the clock.
    pub fuel_slice: u64,
    pub stack_bytes: usize,
    pub recursion: usize,
    pub host_calls: u32,
    pub deadline: std::time::Duration,
    /// Requests that may wait behind the running one.
    pub queue: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // Compiled code can take 40 times the size of a crafted file, and
            // that memory is outside `memory_bytes`. The MCP guest has about 150 KB.
            module_bytes: 1024 * 1024,
            memory_bytes: 8 * 1024 * 1024,
            table_elements: 4096,
            input_bytes: 64 * 1024,
            output_bytes: 64 * 1024,
            manifest_bytes: 8 * 1024,
            // Measured: the MCP guest needs 0.3 million for a normal call and about
            // 33 million for the densest 64 KiB message.
            fuel: 40_000_000,
            fuel_slice: 200_000,
            stack_bytes: 256 * 1024,
            recursion: 512,
            host_calls: 8,
            deadline: std::time::Duration::from_secs(1),
            queue: 4,
        }
    }
}

/// Why a guest call produced no usable output. The text never contains guest
/// data, so it is safe to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    OutOfFuel,
    Deadline,
    /// The guest asked for more memory or table space than allowed.
    ResourceLimit,
    Trap(String),
    /// The guest broke the ABI: bad pointer, bad length, failed `alloc`.
    Contract(&'static str),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfFuel => f.write_str("instruction limit reached"),
            Self::Deadline => f.write_str("deadline reached"),
            Self::ResourceLimit => f.write_str("memory or table limit reached"),
            Self::Trap(code) => write!(f, "guest trapped: {code}"),
            Self::Contract(what) => write!(f, "ABI violation: {what}"),
        }
    }
}
impl std::error::Error for CallError {}

/// What `device_info` may do during one call.
#[derive(Debug, Clone)]
pub enum DeviceAccess {
    /// The client, the configuration or the manifest lacks `device.read`.
    Denied,
    Unavailable,
    /// A snapshot taken before the guest was entered.
    Ready(Arc<[u8]>),
}

struct State {
    space: Space,
    /// `None` while the module is being loaded: any device call is then a trap.
    device: Option<DeviceAccess>,
    host_calls_left: u32,
}

/// Memory and table limits. A request above them is a trap.
///
/// Not `StoreLimits::trap_on_grow_failure`: that also traps when a growth only
/// ran out of the current fuel slice, which must stay a resumable pause. The
/// default `*_grow_failed` methods keep it one.
struct Space {
    memory_bytes: usize,
    table_elements: usize,
}

impl ResourceLimiter for Space {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, LimiterError> {
        within(desired, self.memory_bytes, maximum)
    }
    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, LimiterError> {
        within(desired, self.table_elements, maximum)
    }
    fn instances(&self) -> usize {
        1
    }
    fn tables(&self) -> usize {
        1
    }
    fn memories(&self) -> usize {
        1
    }
}

fn within(desired: usize, limit: usize, declared: Option<usize>) -> Result<bool, LimiterError> {
    if desired > limit {
        return Err(LimiterError::ResourceLimiterDeniedAllocation);
    }
    // Above the module's own maximum the guest gets the usual -1.
    Ok(declared.is_none_or(|maximum| desired <= maximum))
}

#[derive(Debug)]
struct HostTrap(&'static str);
impl fmt::Display for HostTrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl wasmi::errors::HostError for HostTrap {}

pub struct Extension {
    engine: Engine,
    module: Module,
    linker: Linker<State>,
    manifest: Manifest,
    sha256: String,
    limits: Limits,
}

impl Extension {
    /// Compiles and checks a module. Runs only `manifest()`, without device
    /// access. `expected_id` and `expected_sha256` come from trusted
    /// configuration.
    pub fn load(
        bytes: &[u8],
        expected_id: &str,
        expected_sha256: &str,
        limits: Limits,
    ) -> Result<Self> {
        if bytes.len() > limits.module_bytes {
            bail!("module is larger than {} bytes", limits.module_bytes);
        }
        let sha256 = hex(&Sha256::digest(bytes));
        if !sha256.eq_ignore_ascii_case(expected_sha256) {
            bail!("module checksum does not match the configuration");
        }

        let mut config = Config::default();
        config
            .consume_fuel(true)
            // A start function would run guest code outside any request.
            .allow_start_fn(false)
            .wasm_multi_memory(false)
            // Blocks with many results let a few bytes of code compile to
            // hundreds: a 4 MiB file took 1 GiB. Rust does not emit them.
            .wasm_multi_value(false)
            .set_max_recursion_depth(limits.recursion)
            .set_max_stack_height(limits.stack_bytes)
            .set_max_cached_stacks(1)
            // All code is checked here, and fuel use does not depend on
            // which call came first.
            .compilation_mode(CompilationMode::Eager)
            .enforced_limits(EnforcedLimits::strict());
        let engine = Engine::new(&config);
        let module = Module::new(&engine, bytes).map_err(|e| anyhow!("invalid module: {e}"))?;
        let uses_device = check_imports(&module)?;

        let mut linker = Linker::new(&engine);
        linker
            .func_wrap(abi::IMPORT_MODULE, abi::IMPORT_DEVICE_INFO, device_info)
            .map_err(|e| anyhow!("link host functions: {e}"))?;

        let mut extension = Self {
            engine,
            module,
            linker,
            manifest: Manifest {
                id: String::new(),
                version: String::new(),
                abi: 0,
                permissions: Vec::new(),
            },
            sha256,
            limits,
        };
        let raw = extension.read_manifest().context("read module manifest")?;
        let manifest = Manifest::parse(&raw)?;
        if manifest.id != expected_id {
            bail!("module id does not match the configuration");
        }
        if uses_device
            && !manifest
                .permissions
                .iter()
                .any(|p| p == abi::PERMISSION_DEVICE_READ)
        {
            bail!("module imports device_info but its manifest does not request device.read");
        }
        extension.manifest = manifest;
        Ok(extension)
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    fn read_manifest(&self) -> Result<Vec<u8>, CallError> {
        let deadline = Instant::now() + self.limits.deadline;
        let mut guest = Guest::new(self, None, deadline)?;
        // Resolve the other exports too, so a broken module fails at load.
        guest.func::<i32, i32>("alloc")?;
        guest.func::<(i32, i32), i64>("handle")?;
        let manifest = guest.func::<(), i64>("manifest")?;
        let packed = guest.run(&manifest, ())?;
        guest.output(packed, self.limits.manifest_bytes)
    }

    /// Runs `handle` in a new instance. Blocks the thread; bounded by `fuel`
    /// and `deadline`.
    pub fn handle(
        &self,
        input: &[u8],
        device: DeviceAccess,
        deadline: Instant,
    ) -> Result<Vec<u8>, CallError> {
        if input.len() > self.limits.input_bytes {
            return Err(CallError::Contract("input is too large"));
        }
        let mut guest = Guest::new(self, Some(device), deadline)?;
        let alloc = guest.func::<i32, i32>("alloc")?;
        let handle = guest.func::<(i32, i32), i64>("handle")?;
        let len = input.len() as i32;
        let ptr = guest.run(&alloc, len)?;
        if ptr == 0 {
            return Err(CallError::Contract("alloc failed"));
        }
        guest
            .memory
            .write(&mut guest.store, ptr as u32 as usize, input)
            .map_err(|_| CallError::Contract("alloc returned an address outside memory"))?;
        let packed = guest.run(&handle, (ptr, len))?;
        guest.output(packed, self.limits.output_bytes)
    }
}

/// One instance and its remaining budget.
struct Guest {
    store: Store<State>,
    instance: Instance,
    memory: Memory,
    fuel_left: u64,
    slice: u64,
    deadline: Instant,
}

impl Guest {
    fn new(
        extension: &Extension,
        device: Option<DeviceAccess>,
        deadline: Instant,
    ) -> Result<Self, CallError> {
        if Instant::now() >= deadline {
            return Err(CallError::Deadline);
        }
        let limits = &extension.limits;
        let mut store = Store::new(
            &extension.engine,
            State {
                space: Space {
                    memory_bytes: limits.memory_bytes,
                    table_elements: limits.table_elements,
                },
                device,
                host_calls_left: limits.host_calls,
            },
        );
        store.limiter(|state| &mut state.space);
        // Instantiation runs no guest code (start functions are refused), only
        // segment copies bounded by the module size, so it needs no slices.
        store.set_fuel(limits.fuel).map_err(classify)?;
        let instance = extension
            .linker
            .instantiate_and_start(&mut store, &extension.module)
            .map_err(classify)?;
        let fuel_left = store.get_fuel().map_err(classify)?;
        store.set_fuel(0).map_err(classify)?;
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or(CallError::Contract("missing export: memory"))?;
        Ok(Self {
            store,
            instance,
            memory,
            fuel_left,
            slice: limits.fuel_slice,
            deadline,
        })
    }

    fn func<P: WasmParams, R: WasmResults>(
        &self,
        name: &'static str,
    ) -> Result<TypedFunc<P, R>, CallError> {
        self.instance
            .get_typed_func(&self.store, name)
            .map_err(|_| match name {
                "alloc" => CallError::Contract("missing or mistyped export: alloc"),
                "manifest" => CallError::Contract("missing or mistyped export: manifest"),
                _ => CallError::Contract("missing or mistyped export: handle"),
            })
    }

    /// Moves fuel from the budget to the store so that it holds at least
    /// `required`, or reports which limit ended the call.
    fn refuel(&mut self, required: u64) -> Result<(), CallError> {
        if Instant::now() >= self.deadline {
            return Err(CallError::Deadline);
        }
        let held = self.store.get_fuel().map_err(classify)?;
        let missing = required.saturating_sub(held);
        if missing > self.fuel_left || self.fuel_left == 0 {
            return Err(CallError::OutOfFuel);
        }
        let grant = self.slice.max(missing).min(self.fuel_left);
        self.fuel_left -= grant;
        self.store.set_fuel(held + grant).map_err(classify)
    }

    fn run<P: WasmParams, R: WasmResults>(
        &mut self,
        func: &TypedFunc<P, R>,
        params: P,
    ) -> Result<R, CallError> {
        if self.store.get_fuel().map_err(classify)? == 0 {
            self.refuel(1)?;
        }
        let mut state = func.call_resumable(&mut self.store, params);
        loop {
            match state.map_err(classify)? {
                TypedResumableCall::Finished(value) => return Ok(value),
                TypedResumableCall::HostTrap(trap) => {
                    return Err(CallError::Trap(trap.host_error().to_string()))
                }
                TypedResumableCall::OutOfFuel(paused) => {
                    self.refuel(paused.required_fuel())?;
                    state = paused.resume(&mut self.store);
                }
            }
        }
    }

    fn output(&self, packed: i64, max: usize) -> Result<Vec<u8>, CallError> {
        let (offset, len) = abi::unpack(packed);
        let (offset, len) = (offset as usize, len as usize);
        if len == 0 {
            return Err(CallError::Contract("empty output"));
        }
        if len > max {
            return Err(CallError::Contract("output is too large"));
        }
        offset
            .checked_add(len)
            .and_then(|end| self.memory.data(&self.store).get(offset..end))
            .map(<[u8]>::to_vec)
            .ok_or(CallError::Contract("output is outside memory"))
    }
}

/// `luna_v1.device_info(out_ptr, capacity) -> len | error`.
fn device_info(
    mut caller: Caller<'_, State>,
    out_ptr: i32,
    capacity: i32,
) -> Result<i32, wasmi::Error> {
    let state = caller.data_mut();
    let Some(device) = state.device.clone() else {
        return Err(wasmi::Error::host(HostTrap(
            "device access while the module is loading",
        )));
    };
    state.host_calls_left = state
        .host_calls_left
        .checked_sub(1)
        .ok_or_else(|| wasmi::Error::host(HostTrap("too many host calls")))?;
    let data = match device {
        DeviceAccess::Denied => return Ok(abi::ERR_DENIED),
        DeviceAccess::Unavailable => return Ok(abi::ERR_UNAVAILABLE),
        DeviceAccess::Ready(data) => data,
    };
    if data.len() > capacity as u32 as usize {
        return Ok(abi::ERR_BUFFER_TOO_SMALL);
    }
    let memory = caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmi::Error::host(HostTrap("missing export: memory")))?;
    memory
        .write(&mut caller, out_ptr as u32 as usize, &data)
        .map_err(|_| wasmi::Error::host(HostTrap("device_info buffer is outside memory")))?;
    Ok(data.len() as i32)
}

/// Allows only documented imports. Returns whether the device is used.
fn check_imports(module: &Module) -> Result<bool> {
    let mut uses_device = false;
    for import in module.imports() {
        let known = import.module() == abi::IMPORT_MODULE
            && import.name() == abi::IMPORT_DEVICE_INFO
            && matches!(import.ty(), ExternType::Func(ty)
                if ty.params() == [ValType::I32, ValType::I32] && ty.results() == [ValType::I32]);
        if !known {
            // The names come from the module, so they stay out of the message.
            bail!("module has an import that ABI v1 does not define");
        }
        uses_device = true;
    }
    Ok(uses_device)
}

fn classify(error: wasmi::Error) -> CallError {
    match error.kind() {
        ErrorKind::TrapCode(TrapCode::OutOfFuel) => CallError::OutOfFuel,
        ErrorKind::TrapCode(TrapCode::GrowthOperationLimited) => CallError::ResourceLimit,
        ErrorKind::TrapCode(code) => CallError::Trap(code.to_string()),
        ErrorKind::Memory(MemoryError::ResourceLimiterDeniedAllocation)
        | ErrorKind::Table(TableError::ResourceLimiterDeniedAllocation)
        | ErrorKind::Instantiation(
            InstantiationError::FailedToInstantiateMemory(
                MemoryError::ResourceLimiterDeniedAllocation,
            )
            | InstantiationError::FailedToInstantiateTable(
                TableError::ResourceLimiterDeniedAllocation,
            )
            | InstantiationError::TooManyTables
            | InstantiationError::TooManyMemories,
        ) => CallError::ResourceLimit,
        ErrorKind::Memory(_) | ErrorKind::Table(_) | ErrorKind::Instantiation(_) => {
            CallError::Contract("the module cannot be instantiated")
        }
        _ => CallError::Trap("guest failed".into()),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
