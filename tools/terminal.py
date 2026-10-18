import asyncio

class TerminalTool:
    name = 'terminal'
    
    def __init__(self, scope, sandbox=None):
        self.scope = scope
        self.sandbox = sandbox
    
    async def execute(self, command: str, timeout: int = 30) -> dict:
        if not self.sandbox:
            return {"error": "Sandbox not initialized."}
            
        # Override sandbox timeout if needed, but here we just use the global sandbox
        result = await self.sandbox.execute(command)
        return {
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "timed_out": result.timed_out,
            "duration": result.duration
        }
