"""Only operator-safe messages may cross an MCP or guest transport boundary."""


class Fault(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        retry: bool = False,
        next_step: str = "Check vm_status and vm_capabilities before continuing.",
    ):
        super().__init__(message)
        self.code, self.message = code, message
        self.retry, self.next_step = retry, next_step

    def result(self):
        return {
            "ok": False,
            "code": self.code,
            "summary": self.message,
            "retry_safe": self.retry,
            "next_step": self.next_step,
        }
