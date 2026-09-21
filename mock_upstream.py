from fastapi import FastAPI, Request
app = FastAPI()

@app.post("/{path:path}")
async def echo(path: str, request: Request):
    return {"upstream_received": await  request.json()}
