import contextvars,ctypes,os,signal
ACTIVE=contextvars.ContextVar('persistent-authentication-session',default=None)
class SessionPause(BaseException):pass
def child_guard():
    if ACTIVE.get() is None:return None
    parent=os.getpid()
    def guard():
        libc=ctypes.CDLL(None,use_errno=True)
        if libc.prctl(1,signal.SIGKILL,0,0,0)!=0:raise OSError(ctypes.get_errno(),'prctl')
        if os.getppid()!=parent:os._exit(91)
    return guard
