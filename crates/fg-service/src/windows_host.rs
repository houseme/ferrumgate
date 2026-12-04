//! Runs FerrumGate inside the Windows Service Control Manager dispatcher.

use std::{
    ffi::OsString,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, ensure};
use windows_service::{
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

use crate::{ServiceController, unit::NAME};

const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;
const START_WAIT_HINT: Duration = Duration::from_secs(30);
const STOP_WAIT_HINT: Duration = Duration::from_secs(30);

type Workload = Box<dyn FnOnce(Option<ServiceController>) -> Result<()> + Send>;

#[derive(Default)]
struct Dispatch {
    workload: Option<Workload>,
    finished: Option<Result<()>>,
}

static DISPATCH: Mutex<Dispatch> = Mutex::new(Dispatch {
    workload: None,
    finished: None,
});

windows_service::define_windows_service!(ffi_service_main, service_main);

/// Execute the workload in the SCM, or run it directly if launched as a console process.
///
/// Call from the process's main thread before starting application work. SCM start arguments
/// are ignored so the executable uses the configuration from its registered command line.
///
/// # Errors
/// Returns a dispatcher, status reporting, or workload error.
pub fn dispatch_windows_service(
    workload: impl FnOnce(Option<ServiceController>) -> Result<()> + Send + 'static,
) -> Result<()> {
    // Keep ownership of the sole dispatcher call while the SCM callback takes the workload.
    static CALL: Mutex<()> = Mutex::new(());
    let _call = CALL
        .try_lock()
        .map_err(|_| anyhow!("Windows service dispatcher is busy"))?;
    DISPATCH
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .workload = Some(Box::new(workload));
    let result = service_dispatcher::start(NAME, ffi_service_main);
    let Dispatch { workload, finished } =
        std::mem::take(&mut *DISPATCH.lock().unwrap_or_else(PoisonError::into_inner));
    match result {
        Ok(()) => finished.context("Windows service exited before running FerrumGate")?,
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) =>
        {
            workload.context("Windows service workload already started")?(None)
        }
        Err(error) => Err(error).context("attach to the Windows Service Control Manager"),
    }
}

fn service_main(_: Vec<OsString>) {
    let workload = DISPATCH
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .workload
        .take();
    let control = Control::default();
    let controller = ServiceController {
        native: Some(control.clone()),
        ..ServiceController::new()
    };
    let result = (|| {
        control.register(controller.token())?;
        let workload = workload.context("Windows service workload missing")?;
        // A panic must become a service failure instead of unwinding through the SCM callback.
        catch_unwind(AssertUnwindSafe(|| workload(Some(controller))))
            .map_err(|_| anyhow!("FerrumGate Windows service workload panicked"))?
    })();
    if let Err(error) = &result {
        tracing::error!(%error, "FerrumGate Windows service stopped with an error");
    }
    let exit_code = if result.is_ok() {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(1)
    };
    // SCM can release the dispatcher immediately after STOPPED. Serialize the result with it.
    let mut dispatch = DISPATCH.lock().unwrap_or_else(PoisonError::into_inner);
    let stopped = control.report_stopped(exit_code);
    dispatch.finished = Some(result.and(stopped));
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Control {
    status: Arc<Mutex<Option<(ServiceStatusHandle, ServiceState)>>>,
}

impl Control {
    fn register(&self, stop: crate::CancellationToken) -> Result<()> {
        let control = self.clone();
        let handle = service_control_handler::register(NAME, move |event| match event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let mut status = control
                    .status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some((handle, phase)) = status.as_mut()
                    && *phase == ServiceState::Running
                {
                    *phase = ServiceState::StopPending;
                    if let Err(error) = set_status(*handle, *phase, ServiceExitCode::Win32(0)) {
                        tracing::warn!(%error, "could not report Windows service stop pending");
                    }
                    stop.cancel();
                }
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        })
        .context("register the Windows service control handler")?;
        let mut status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        *status = Some((handle, ServiceState::StartPending));
        set_status(
            handle,
            ServiceState::StartPending,
            ServiceExitCode::Win32(0),
        )
    }

    pub(crate) fn report_ready(&self) -> Result<()> {
        let mut status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        let (handle, phase) = status
            .as_mut()
            .context("Windows service handler not registered")?;
        ensure!(
            *phase == ServiceState::StartPending,
            "Windows service already started"
        );
        set_status(*handle, ServiceState::Running, ServiceExitCode::Win32(0))?;
        *phase = ServiceState::Running;
        Ok(())
    }

    fn report_stopped(&self, exit_code: ServiceExitCode) -> Result<()> {
        let mut status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((handle, _)) = status.take() {
            set_status(handle, ServiceState::Stopped, exit_code)?;
        }
        Ok(())
    }
}

fn set_status(
    handle: ServiceStatusHandle,
    state: ServiceState,
    exit_code: ServiceExitCode,
) -> Result<()> {
    let wait_hint = match state {
        ServiceState::StartPending => START_WAIT_HINT,
        ServiceState::StopPending => STOP_WAIT_HINT,
        _ => Duration::ZERO,
    };
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code,
            checkpoint: u32::from(!wait_hint.is_zero()),
            wait_hint,
            process_id: None,
        })
        .with_context(|| format!("report Windows service status {state:?}"))
}
