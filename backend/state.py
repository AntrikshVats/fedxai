"""Process-wide application state shared between main.py and the API routers."""
engine = None  # core.engine.Engine, set by main.load_models()


def require_engine():
    from fastapi import HTTPException
    if engine is None:
        raise HTTPException(status_code=503, detail="Models not loaded")
    return engine
