from auto_firm_agent.agent_core.context import FlexibleContext
from auto_firm_agent.agent_core.firmware.tools.shell_executor import ShellExecutorTool


def make_tool(tmp_path):
    return ShellExecutorTool(
        context=FlexibleContext(
            base_path=tmp_path.as_posix(),
            current_dir=tmp_path.as_posix(),
            max_shell_output_chars=12000,
        )
    )


def test_shell_executor_strips_fixed_stderr_suppression(tmp_path):
    (tmp_path / "a.php").write_text("<?php echo 1;", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("find . -name '*.php' 2>/dev/null")

    assert "Exit Code: 0" in result
    assert "a.php" in result


def test_shell_executor_output_offset_reads_later_window(tmp_path):
    (tmp_path / "large.txt").write_text("0123456789" * 50, encoding="utf-8")
    tool = ShellExecutorTool(
        context=FlexibleContext(
            base_path=tmp_path.as_posix(),
            current_dir=tmp_path.as_posix(),
            max_shell_output_chars=20,
        )
    )

    first = tool.execute_shell("cat large.txt")
    second = tool.execute_shell("cat large.txt", output_offset=20)

    assert "characters 0-20 of 500" in first
    assert "next_offset=20" in first
    assert "characters 20-40 of 500" in second
    assert "next_offset=40" in second


def test_shell_executor_rejects_invalid_output_offset(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("cat a.txt", output_offset=-1)

    assert "[Tool Usage Error: invalid_output_offset]" in result


def test_shell_executor_cache_key_distinguishes_output_offset(tmp_path):
    tool = make_tool(tmp_path)

    first = tool.cache_key({"command": "cat a.txt"})
    second = tool.cache_key({"command": "cat a.txt", "output_offset": 20})

    assert first["output_offset"] == 0
    assert second["output_offset"] == 20
    assert first != second


def test_shell_executor_duplicate_control_uses_cached_next_offset(tmp_path):
    tool = make_tool(tmp_path)
    tool_input = {"command": "strings fw3"}

    assert tool.duplicate_request_control(tool_input) is None

    second = tool.duplicate_request_control(
        tool_input,
        "[Output window: characters 0-3000 of 9000; next_offset=3000]",
    )
    third = tool.duplicate_request_control(tool_input)
    fourth = tool.duplicate_request_control(tool_input)

    assert "occurrence=2" in second
    assert "output_offset=3000" in second
    assert "occurrence=3" in third
    assert "[Tool Usage Error: repeated_duplicate_command]" in fourth


def test_shell_executor_still_rejects_arbitrary_redirection(tmp_path):
    result = make_tool(tmp_path).execute_shell("cat missing > out.txt")

    assert "[Tool Usage Error: forbidden_shell_syntax]" in result


def test_shell_executor_allows_safe_grep_head_pipeline(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\nbeta\nalpha2\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("grep alpha a.txt | head -1")

    assert "Exit Code: 0" in result
    assert "alpha" in result


def test_shell_executor_preserves_quoted_regex_alternation(tmp_path):
    (tmp_path / "a.txt").write_text("system\npopen\nsocket\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("grep -E 'system|popen' a.txt")

    assert "Exit Code: 0" in result
    assert "system" in result
    assert "popen" in result


def test_shell_executor_preserves_quoted_regex_before_pipeline(tmp_path):
    (tmp_path / "a.txt").write_text("system\npopen\nsocket\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("grep -E 'system|popen' a.txt | head -1")

    assert "Exit Code: 0" in result
    assert "system" in result


def test_shell_executor_allows_safe_find_sort_pipeline(tmp_path):
    (tmp_path / "b").mkdir()
    (tmp_path / "a").mkdir()

    result = make_tool(tmp_path).execute_shell("find . -maxdepth 1 -type d | sort")

    assert "Exit Code: 0" in result
    assert "./a" in result
    assert "./b" in result


def test_shell_executor_allows_safe_cat_head_pipeline(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\nbeta\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("cat a.txt | head -1")

    assert "Exit Code: 0" in result
    assert "alpha" in result


def test_shell_executor_allows_safe_ls_grep_pipeline(tmp_path):
    (tmp_path / "alpha").mkdir()
    (tmp_path / "beta").mkdir()

    result = make_tool(tmp_path).execute_shell("ls -1F | grep '/'")

    assert "Exit Code: 0" in result
    assert "alpha/" in result
    assert "beta/" in result


def test_shell_executor_allows_line_count_with_wc(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\nbeta\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("wc -l a.txt")

    assert "Exit Code: 0" in result
    assert "2" in result


def test_shell_executor_expands_safe_file_glob(tmp_path):
    (tmp_path / "httpd").write_text("ELF-ish\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir()

    result = make_tool(tmp_path).execute_shell("file *")

    assert "Exit Code: 0" in result
    assert "httpd" in result
    assert "scripts" in result
    assert "cannot stat" not in result


def test_shell_executor_expands_safe_grep_glob(tmp_path):
    (tmp_path / "a.lua").write_text("alpha\n", encoding="utf-8")
    (tmp_path / "b.lua").write_text("beta\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("grep alpha *.lua")

    assert "Exit Code: 0" in result
    assert "a.lua" in result
    assert "alpha" in result


def test_shell_executor_rejects_parent_glob_escape(tmp_path):
    result = make_tool(tmp_path).execute_shell("file ../*")

    assert "[Tool Usage Error: path_outside_scope]" in result
    assert "../*" in result


def test_shell_executor_strips_stderr_suppression_before_pipeline(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("find . -type f 2>/dev/null | head -1")

    assert "Exit Code: 0" in result
    assert "a.txt" in result


def test_shell_executor_rejects_unapproved_pipeline_stage(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("cat a.txt | sh")

    assert "[Tool Usage Error: forbidden_pipeline]" in result


def test_shell_executor_rejects_find_delete_option(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("find . -name '*.txt' -delete")

    assert "[Tool Usage Error: forbidden_read_write_option]" in result


def test_shell_executor_rejects_find_exec_option(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("find . -name '*.txt' -exec cat {} +")

    assert "[Tool Usage Error: forbidden_read_write_option]" in result


def test_shell_executor_rejects_sort_output_option(tmp_path):
    (tmp_path / "a.txt").write_text("beta\nalpha\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("sort -o sorted.txt a.txt")

    assert "[Tool Usage Error: forbidden_read_write_option]" in result


def test_shell_executor_rejects_path_escape_in_pipeline(tmp_path):
    (tmp_path / "a.txt").write_text("alpha\n", encoding="utf-8")

    result = make_tool(tmp_path).execute_shell("grep alpha ../outside.txt | head -1")

    assert "[Tool Usage Error: path_outside_scope]" in result


def test_shell_executor_rejects_current_dir_with_shared_prefix_outside_base(tmp_path):
    firmware = tmp_path / "fw"
    sibling = tmp_path / "fw2"
    firmware.mkdir()
    sibling.mkdir()

    tool = ShellExecutorTool(
        context=FlexibleContext(
            base_path=firmware.as_posix(),
            current_dir=sibling.as_posix(),
            max_shell_output_chars=12000,
        )
    )

    result = tool.execute_shell("ls .")

    assert "[Tool Usage Error: path_outside_scope]" in result
    assert "is not within the firmware root directory" in result
