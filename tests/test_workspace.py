from auto_firm_agent.workspace.manager import WorkspaceManager


def test_workspace_creates_project_local_run_dirs(tmp_path):
    manager = WorkspaceManager(project_root=tmp_path)
    workspace = manager.prepare(tmp_path / ".afa-runs" / "case1")

    assert workspace.run_dir.exists()
    assert workspace.logs_dir.exists()
    assert workspace.artifacts_dir.exists()
    assert workspace.reports_dir.exists()


def test_workspace_allows_output_outside_project(tmp_path):
    manager = WorkspaceManager(project_root=tmp_path)
    workspace = manager.prepare(tmp_path.parent / "outside-run")

    assert workspace.run_dir == (tmp_path.parent / "outside-run").resolve()
    assert workspace.logs_dir.exists()
    assert workspace.artifacts_dir.exists()
    assert workspace.reports_dir.exists()
