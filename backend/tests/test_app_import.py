def test_fastapi_application_registers_all_routes() -> None:
    from app.main import app

    paths = {route.path for route in app.routes}
    assert "/api/access-checks" in paths
    assert "/api/auth-profiles" in paths
    assert "/api/mcp/catalog" in paths
    assert "/api/schedules" in paths
    assert "/api/tasks/{task_id}/runtime" in paths
    assert "/api/tasks/{task_id}/conversation" in paths
    assert "/api/tasks/{task_id}/continue" in paths
    assert "/api/tasks/{task_id}/report" in paths
    assert "/api/tasks/{task_id}/workers/{worker_id}/steer" in paths
    assert "/api/tasks/{task_id}/workers/{worker_id}/stop" in paths
