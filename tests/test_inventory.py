from auto_firm_agent.inventory.scanner import InventoryScanner


def test_inventory_scanner_classifies_assets(tmp_path):
    firmware = tmp_path / "firmware"
    (firmware / "www" / "cgi-bin").mkdir(parents=True)
    (firmware / "etc" / "init.d").mkdir(parents=True)
    (firmware / "bin").mkdir()
    (firmware / "www" / "cgi-bin" / "apply.cgi").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (firmware / "etc" / "init.d" / "rcS").write_text("#!/bin/sh\nuhttpd -f\n", encoding="utf-8")
    (firmware / "bin" / "httpd").write_bytes(b"\x7fELFfake")

    inventory = InventoryScanner(max_file_size_mb=1).scan(firmware)
    kinds = {asset.kind for asset in inventory.assets}

    assert "script" in kinds
    assert "startup" in kinds
    assert "elf" in kinds
    assert inventory.root == firmware

def test_inventory_scanner_classifies_archives_and_binary_files(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    (firmware / "appconfig.tar.xz").write_bytes(b"\xfd7zXZ\x00system(`reboot`)password")
    (firmware / "blob.bin").write_bytes(b"\x00\x01system(admin)")

    inventory = InventoryScanner(max_file_size_mb=1).scan(firmware)
    by_name = {asset.relative_path: asset for asset in inventory.assets}

    assert by_name["appconfig.tar.xz"].kind == "archive"
    assert by_name["blob.bin"].kind == "binary"
def test_inventory_scanner_records_file_metadata(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    script = firmware / "apply.cgi"
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    script.chmod(0o755)
    link = firmware / "apply-link.cgi"
    link.symlink_to(script)

    inventory = InventoryScanner(max_file_size_mb=1).scan(firmware)
    by_name = {asset.relative_path: asset for asset in inventory.assets}

    assert by_name["apply.cgi"].sha256
    assert by_name["apply.cgi"].mode.endswith("755")
    assert by_name["apply-link.cgi"].is_symlink is True
    assert by_name["apply-link.cgi"].symlink_target == script.as_posix()


def test_inventory_scanner_records_broken_symlink(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    link = firmware / "missing"
    link.symlink_to(firmware / "does-not-exist")

    inventory = InventoryScanner(max_file_size_mb=1).scan(firmware)
    asset = inventory.assets[0]

    assert asset.relative_path == "missing"
    assert asset.is_symlink is True
    assert asset.size == 0
    assert asset.sha256 == ""


def test_inventory_scanner_skips_luabyte_generated_output(tmp_path):
    firmware = tmp_path / "firmware"
    (firmware / ".luabyte-output").mkdir(parents=True)
    (firmware / ".luabyte-output" / "run_luabyte.py").write_text("generated runner\n", encoding="utf-8")
    (firmware / "handler.lua").write_text("os.execute(cmd)\n", encoding="utf-8")

    inventory = InventoryScanner(max_file_size_mb=1).scan(firmware)

    assert [asset.relative_path for asset in inventory.assets] == ["handler.lua"]



def test_inventory_scanner_skips_auto_firm_agent_luabyte_generated_paths(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    (firmware / "var").mkdir()
    (firmware / "var" / "auto-firm-agent-luabyte-12345").mkdir()
    (firmware / "var" / "auto-firm-agent-luabyte-12345" / "report.lua").write_text("generated output\n", encoding="utf-8")
    (firmware / "auto-firm-agent-luabyte-manifest.json").write_text("generated file\n", encoding="utf-8")
    (firmware / "handler.lua").write_text("os.execute(cmd)\n", encoding="utf-8")

    inventory = InventoryScanner(max_file_size_mb=1).scan(firmware)

    assert [asset.relative_path for asset in inventory.assets] == ["handler.lua"]


def test_inventory_scanner_does_not_write_to_firmware(tmp_path):
    firmware = tmp_path / "firmware"
    firmware.mkdir()
    before = set(firmware.iterdir())

    InventoryScanner(max_file_size_mb=1).scan(firmware)

    assert set(firmware.iterdir()) == before
