import asyncio

class CodeExecutorTool:
    name = 'code_executor'
    
    def __init__(self, scope, sandbox=None):
        self.scope = scope
        self.sandbox = sandbox
    
    async def execute(self, code: str, language: str = 'python') -> dict:
        if not self.sandbox:
            return {"error": "Sandbox not initialized."}
            
        if language.lower() != 'python':
            return {"error": f"Language {language} is not supported. Only python is supported."}
            
        result = await self.sandbox.execute_python(code)
        return {
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "timed_out": result.timed_out,
            "duration": result.duration
        }
