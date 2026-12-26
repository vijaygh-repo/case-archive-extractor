#!/usr/bin/env python3
"""Automated unit and integration tests for case_extract.py."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import case_extract  # noqa: E402


def make_tar_bytes(
    entries: dict[str, bytes | tuple[str, str]],
    compression: str = "",
    dir_modes: dict[str, int] | None = None,
) -> bytes:
    """
    Build an in-memory tar(.gz/.bz2/.xz) archive.
    entries values:
      - bytes: regular file content
      - ("symlink", target): symbolic link
    """
    buf = io.BytesIO()
    mode = f"w:{compression}" if compression else "w"
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        if dir_modes:
            for dname, dmode in dir_modes.items():
                ti = tarfile.TarInfo(name=dname)
                ti.type = tarfile.DIRTYPE
                ti.mode = dmode
                ti.mtime = int(time.time())
                tf.addfile(ti)
        for name, payload in entries.items():
            ti = tarfile.TarInfo(name=name)
            ti.mtime = int(time.time())
            if isinstance(payload, tuple) and payload[0] == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.linkname = payload[1]
                tf.addfile(ti)
            else:
                assert isinstance(payload, bytes)
                ti.size = len(payload)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(payload))
    return buf.getvalue()


def make_zip_bytes(entries: dict[str, bytes], symlink_entries: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if symlink_entries:
            for name, target in symlink_entries.items():
                zi = zipfile.ZipInfo(name)
                zi.create_system = 3  # Unix
                zi.external_attr = (0o120777 << 16)
                zf.writestr(zi, target.encode("utf-8"))
    return buf.getvalue()


class CaseExtractEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name).resolve()
        self.case_dir = self.root / "01699999"
        self.case_dir.mkdir(parents=True)
        self.logger = case_extract.setup_logger(None, verbose=False, console=False)
        self.state = case_extract.StateStore(self.root / case_extract.STATE_DIR_NAME / case_extract.STATE_FILE_NAME)
        self.engine = case_extract.ExtractorEngine(root_dir=self.root, state=self.state, logger=self.logger)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_all_archive_formats_preserve_originals(self) -> None:
        files_spec = {
            "zip_bundle.zip": make_zip_bytes({"a/hello.txt": b"from zip"}),
            "plain_bundle.tar": make_tar_bytes({"a/hello.txt": b"from tar"}, compression=""),
            "gz_bundle.tar.gz": make_tar_bytes({"a/hello.txt": b"from tar.gz"}, compression="gz"),
            "tgz_bundle.tgz": make_tar_bytes({"a/hello.txt": b"from tgz"}, compression="gz"),
            "bz2_bundle.tar.bz2": make_tar_bytes({"a/hello.txt": b"from bz2"}, compression="bz2"),
            "xz_bundle.tar.xz": make_tar_bytes({"a/hello.txt": b"from xz"}, compression="xz"),
        }
        for name, raw in files_spec.items():
            (self.case_dir / name).write_bytes(raw)

        summary = self.engine.process_target(self.case_dir)
        self.assertEqual(summary.failed, 0, summary.errors)
        self.assertEqual(summary.bundles_extracted, 6)

        expected = {
            "zip_bundle": b"from zip",
            "plain_bundle": b"from tar",
            "gz_bundle": b"from tar.gz",
            "tgz_bundle": b"from tgz",
            "bz2_bundle": b"from bz2",
            "xz_bundle": b"from xz",
        }
        for stem, content in expected.items():
            extracted_file = self.case_dir / stem / "a" / "hello.txt"
            self.assertTrue(extracted_file.is_file(), f"Missing {extracted_file}")
            self.assertEqual(extracted_file.read_bytes(), content)

        # Originals must still exist
        for name in files_spec:
            self.assertTrue((self.case_dir / name).is_file(), f"Original deleted: {name}")

        # Second run must skip all already-extracted bundles
        rerun = self.engine.process_target(self.case_dir)
        self.assertEqual(rerun.bundles_extracted, 0)
        self.assertEqual(rerun.skipped, 6)

    def test_multi_host_opt_bundles_do_not_collide(self) -> None:
        host1 = self.case_dir / "host01_OpsManager_1700000001.tgz"
        host2 = self.case_dir / "host02_OpsManager_1700000002.tgz"
        host1.write_bytes(make_tar_bytes({"opt/mongodb/mms/logs/mms0.log": b"host-1-log"}, "gz"))
        host2.write_bytes(make_tar_bytes({"opt/mongodb/mms/logs/mms0.log": b"host-2-log"}, "gz"))

        summary = self.engine.process_target(self.case_dir)
        self.assertEqual(summary.failed, 0)
        self.assertEqual(summary.bundles_extracted, 2)

        p1 = self.case_dir / "host01_OpsManager_1700000001" / "opt/mongodb/mms/logs/mms0.log"
        p2 = self.case_dir / "host02_OpsManager_1700000002" / "opt/mongodb/mms/logs/mms0.log"
        self.assertEqual(p1.read_bytes(), b"host-1-log")
        self.assertEqual(p2.read_bytes(), b"host-2-log")
        self.assertFalse((self.case_dir / "opt").exists())
        self.assertFalse((self.case_dir / "opt 2").exists())

    def test_smart_single_root_unwrap_avoids_double_nesting(self) -> None:
        stem = "diagnostics_2026-12-12_06_00_42Z"
        zf_bytes = make_zip_bytes({
            f"{stem}/global/appVersion.txt": b"8.0.29",
            f"{stem}/global/appDBConfig.txt": b"rs0",
            "__MACOSX/._diagnostics": b"cruft",
            ".DS_Store": b"cruft",
        })
        archive = self.case_dir / f"{stem}.zip"
        archive.write_bytes(zf_bytes)

        summary = self.engine.process_target(archive)
        self.assertEqual(summary.failed, 0)
        # Should unwrap directly to <case>/<stem>/global/appVersion.txt (not <stem>/<stem>/...)
        self.assertEqual((self.case_dir / stem / "global" / "appVersion.txt").read_bytes(), b"8.0.29")
        self.assertFalse((self.case_dir / stem / stem).exists())

    def test_same_stem_different_extensions_do_not_overwrite(self) -> None:
        (self.case_dir / "logs.tar.gz").write_bytes(make_tar_bytes({"one.txt": b"tar-version"}, "gz"))
        (self.case_dir / "logs.zip").write_bytes(make_zip_bytes({"two.txt": b"zip-version"}))

        summary = self.engine.process_target(self.case_dir)
        self.assertEqual(summary.failed, 0)
        self.assertEqual(summary.bundles_extracted, 2)
        self.assertTrue((self.case_dir / "logs" / "one.txt").is_file())
        self.assertTrue((self.case_dir / "logs_zip" / "two.txt").is_file())

    def test_nested_bundles_and_rotated_gz_logs_with_restrictive_dir_modes(self) -> None:
        gz_log_1 = gzip.compress(b"2026-11-21 daemon log line\n")
        gz_log_2 = gzip.compress(b"2026-11-27 rotated daemon.log-YYYYMMDD.gz\n")
        gz_log_3 = gzip.compress(b"2026-07-23 backup agent rotated log\n")
        bz2_log = bz2.compress(b"bzip2 rotated log\n")
        xz_log = lzma.compress(b"xz rotated log\n")

        inner_host_tgz = make_tar_bytes(
            {
                "opt/mongodb/mms/logs/daemon.20261121.log.gz": gz_log_1,
                "opt/mongodb/mms/logs/daemon.log-20261127.gz": gz_log_2,
                "var/log/mongodb-mms-automation/backup-agent.log.2026-07-23T02-32-23.gz": gz_log_3,
                "var/log/mongodb-mms-automation/audit.log.bz2": bz2_log,
                "var/log/mongodb-mms-automation/trace.log.xz": xz_log,
            },
            compression="gz",
            dir_modes={"opt/mongodb/mms/logs": 0o500},  # Read-only dir mode from customer root tarball
        )
        inner_zip = make_zip_bytes({
            "pod_logs/mongodb.log.gz": gzip.compress(b"mongod structured json log\n"),
        })
        outer_bundle = make_tar_bytes(
            {
                "nodeA_OpsManager.tgz": inner_host_tgz,
                "k8s_pod_logs.zip": inner_zip,
            },
            compression="gz",
        )
        outer_path = self.case_dir / "opsmgr_logs.tar.gz"
        outer_path.write_bytes(outer_bundle)

        summary = self.engine.process_target(self.case_dir)
        self.assertEqual(summary.failed, 0, summary.errors)
        self.assertEqual(summary.bundles_extracted, 1)
        self.assertEqual(summary.nested_bundles_extracted, 2)
        self.assertEqual(summary.logs_decompressed, 6)

        base_a = self.case_dir / "opsmgr_logs" / "nodeA_OpsManager"
        self.assertEqual(
            (base_a / "opt/mongodb/mms/logs/daemon.20261121.log").read_bytes(),
            b"2026-11-21 daemon log line\n",
        )
        self.assertEqual(
            (base_a / "opt/mongodb/mms/logs/daemon.log-20261127").read_bytes(),
            b"2026-11-27 rotated daemon.log-YYYYMMDD.gz\n",
        )
        self.assertEqual(
            (base_a / "var/log/mongodb-mms-automation/backup-agent.log.2026-07-23T02-32-23").read_bytes(),
            b"2026-07-23 backup agent rotated log\n",
        )
        self.assertEqual(
            (base_a / "var/log/mongodb-mms-automation/audit.log").read_bytes(),
            b"bzip2 rotated log\n",
        )
        self.assertEqual(
            (base_a / "var/log/mongodb-mms-automation/trace.log").read_bytes(),
            b"xz rotated log\n",
        )
        # Original .gz and nested .tgz files must be preserved
        self.assertTrue((base_a / "opt/mongodb/mms/logs/daemon.log-20261127.gz").is_file())
        self.assertTrue((self.case_dir / "opsmgr_logs" / "nodeA_OpsManager.tgz").is_file())

        base_k8s = self.case_dir / "opsmgr_logs" / "k8s_pod_logs" / "pod_logs"
        self.assertEqual((base_k8s / "mongodb.log").read_bytes(), b"mongod structured json log\n")
        self.assertTrue((base_k8s / "mongodb.log.gz").is_file())

    def test_misnamed_gz_wrapping_tar_is_extracted_as_bundle(self) -> None:
        tar_gz_bytes = make_tar_bytes({"conf/mms.conf": b"mms.centralUrl=https://om\n"}, compression="gz")
        # Customer named a .tar.gz file with only .gz extension
        misnamed = self.case_dir / "customer_upload.gz"
        misnamed.write_bytes(tar_gz_bytes)

        summary = self.engine.process_target(misnamed)
        self.assertEqual(summary.failed, 0)
        self.assertEqual(summary.bundles_extracted, 1)
        self.assertEqual((self.case_dir / "customer_upload" / "conf" / "mms.conf").read_bytes(), b"mms.centralUrl=https://om\n")

    def test_dry_run_and_force_modes(self) -> None:
        arc = self.case_dir / "diag.tgz"
        arc.write_bytes(make_tar_bytes({"info.txt": b"v1"}, "gz"))

        dry = self.engine.process_target(arc, dry_run=True)
        self.assertEqual(dry.bundles_extracted, 1)
        self.assertFalse((self.case_dir / "diag").exists())

        real = self.engine.process_target(arc)
        self.assertEqual(real.bundles_extracted, 1)
        marker = self.case_dir / "diag" / "extra.txt"
        marker.write_text("stale", encoding="utf-8")

        # Without --force, skipped and marker remains
        skip = self.engine.process_target(arc, force=False)
        self.assertEqual(skip.skipped, 1)
        self.assertTrue(marker.exists())

        # With --force, re-extracted cleanly
        forced = self.engine.process_target(arc, force=True)
        self.assertEqual(forced.bundles_extracted, 1)
        self.assertFalse(marker.exists())
        self.assertEqual((self.case_dir / "diag" / "info.txt").read_bytes(), b"v1")

    def test_security_blocks_zip_slip_tar_slip_and_write_through_symlinks(self) -> None:
        outside_sentinel = self.root / "escaped.txt"

        bad_zip = self.case_dir / "evil_zip.zip"
        bad_zip.write_bytes(make_zip_bytes({"../../escaped.txt": b"pwned"}))

        bad_tar = self.case_dir / "evil_tar.tar.gz"
        bad_tar.write_bytes(make_tar_bytes({"foo/../../../escaped.txt": b"pwned"}, "gz"))

        # Symlink-Slip: symlink to /tmp or ../../ followed by writing a file through that symlink
        symlink_slip_tar = self.case_dir / "evil_symlink_slip.tgz"
        symlink_slip_tar.write_bytes(
            make_tar_bytes(
                {
                    "escape_dir": ("symlink", str(self.root)),
                    "escape_dir/escaped.txt": b"pwned via symlink",
                },
                "gz",
            )
        )

        symlink_slip_zip = self.case_dir / "evil_symlink_slip.zip"
        symlink_slip_zip.write_bytes(
            make_zip_bytes(
                {"escape_dir/escaped.txt": b"pwned via zip symlink"},
                symlink_entries={"escape_dir": "../../"},
            )
        )

        for bad in (bad_zip, bad_tar, symlink_slip_tar, symlink_slip_zip):
            res = self.engine.process_target(bad)
            self.assertEqual(res.failed, 1, f"Expected security failure for {bad}")
            self.assertFalse(outside_sentinel.exists())

        # Benign customer Linux bundle with standalone external symlink (e.g. jdk -> /usr/lib/jvm/java-17)
        # must skip the external symlink safely without failing log extraction!
        linux_bundle = self.case_dir / "opsmgr_with_jdk_link (1).tgz"
        linux_bundle.write_bytes(
            make_tar_bytes(
                {
                    "/opt/mongodb/mms/jdk": ("symlink", "/usr/lib/jvm/java-17-openjdk"),
                    "/opt/mongodb/mms/conf/mms.conf": b"safe=true\n",
                },
                "gz",
            )
        )
        ok_res = self.engine.process_target(linux_bundle)
        self.assertEqual(ok_res.failed, 0, ok_res.errors)
        extracted_root = self.case_dir / "opsmgr_with_jdk_link (1)"
        self.assertEqual(
            (extracted_root / "opt/mongodb/mms/conf/mms.conf").read_bytes(),
            b"safe=true\n",
        )
        self.assertFalse((extracted_root / "opt/mongodb/mms/jdk").exists())
        self.assertFalse((extracted_root / "opt/mongodb/mms/jdk").is_symlink())

    def test_double_compressed_tar_gz_gz_extracts_end_to_end(self) -> None:
        inner_tgz = make_tar_bytes({"logs/app.log": b"double-gzipped\n"}, "gz")
        double_gz = self.case_dir / "double_wrapped.tar.gz.gz"
        double_gz.write_bytes(gzip.compress(inner_tgz))

        res = self.engine.process_target(double_gz)
        self.assertEqual(res.failed, 0, res.errors)
        self.assertEqual(
            (self.case_dir / "double_wrapped" / "logs" / "app.log").read_bytes(),
            b"double-gzipped\n",
        )


class WatcherAndDaemonIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        # Ensure any daemon started during test is stopped
        subprocess.run(
            [sys.executable, str(REPO_ROOT / "case_extract.py"), "--root", str(self.root), "stop"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        self._tmp.cleanup()

    def test_live_watcher_baselines_existing_and_handles_crdownload_and_chunked_writes(self) -> None:
        old_case = self.root / "01600001"
        old_case.mkdir()
        legacy_zip = old_case / "legacy.zip"
        legacy_zip.write_bytes(make_zip_bytes({"old.txt": b"do not touch"}))

        live_case = self.root / "01600002"
        live_case.mkdir()

        logger = case_extract.setup_logger(None, verbose=False, console=False)
        state = case_extract.StateStore(self.root / case_extract.STATE_DIR_NAME / case_extract.STATE_FILE_NAME)
        engine = case_extract.ExtractorEngine(root_dir=self.root, state=state, logger=logger)
        watcher = case_extract.CaseFolderWatcher(
            engine=engine,
            settle_seconds=0.25,
            corrupt_grace_seconds=2.0,
            poll_interval=0.3,
            include_existing=False,
        )

        thread = threading.Thread(target=watcher.serve_forever, daemon=True)
        thread.start()
        try:
            time.sleep(0.35)
            # 1) Legacy archive was baselined and NOT extracted
            self.assertFalse((old_case / "legacy").exists())

            # 2) Simulate browser partial download (.crdownload) -> rename to .zip
            crdownload = live_case / "browser_diag.zip.crdownload"
            valid_zip_payload = make_zip_bytes({
                "logs/mongodb.log.gz": gzip.compress(b"live browser download works\n"),
            })
            crdownload.write_bytes(valid_zip_payload[:10])
            time.sleep(0.35)
            # Partial .crdownload must be ignored
            self.assertFalse((live_case / "browser_diag").exists())

            crdownload.write_bytes(valid_zip_payload)
            final_zip = live_case / "browser_diag.zip"
            os.replace(crdownload, final_zip)

            # 3) Simulate slow chunked network download directly to streamed.tar.gz
            full_tgz = make_tar_bytes({"server/status.txt": b"chunked stream complete\n"}, "gz")
            mid = len(full_tgz) // 2
            streamed_tgz = live_case / "streamed.tar.gz"
            streamed_tgz.write_bytes(full_tgz[:mid])
            # Pause longer than settle_seconds (0.25s) but shorter than corrupt_grace_seconds (2.0s)
            time.sleep(0.5)
            self.assertFalse((live_case / "streamed").exists())
            with streamed_tgz.open("ab") as fh:
                fh.write(full_tgz[mid:])

            # Wait for both extractions to complete
            deadline = time.monotonic() + 8.0
            target_log = live_case / "browser_diag" / "logs" / "mongodb.log"
            target_streamed = live_case / "streamed" / "server" / "status.txt"
            while time.monotonic() < deadline:
                if target_log.is_file() and target_streamed.is_file():
                    break
                time.sleep(0.1)

            self.assertTrue(target_log.is_file(), "Watcher did not extract renamed .crdownload -> .zip")
            self.assertEqual(target_log.read_bytes(), b"live browser download works\n")
            self.assertTrue(target_streamed.is_file(), "Watcher did not wait and extract chunked .tar.gz")
            self.assertEqual(target_streamed.read_bytes(), b"chunked stream complete\n")
            # Originals still intact
            self.assertTrue(final_zip.is_file())
            self.assertTrue(streamed_tgz.is_file())

            # 4) Explicit CLI/engine extract on baselined legacy_zip works without --force
            manual_res = engine.process_target(old_case)
            self.assertEqual(manual_res.bundles_extracted, 1)
            self.assertEqual((old_case / "legacy" / "old.txt").read_bytes(), b"do not touch")
        finally:
            watcher.stop()
            thread.join(timeout=5.0)

    def test_cli_daemon_start_status_logs_stop_lifecycle(self) -> None:
        script = str(REPO_ROOT / "case_extract.py")
        case_dir = self.root / "01655555"
        case_dir.mkdir()

        # Start daemon
        start_res = subprocess.run(
            [sys.executable, script, "--root", str(self.root), "start", "--settle-seconds", "0.2"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(start_res.returncode, 0, start_res.stderr)
        self.assertIn("Started background case watcher", start_res.stdout)

        # Status should report RUNNING
        status_res = subprocess.run(
            [sys.executable, script, "--root", str(self.root), "status"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(status_res.returncode, 0)
        self.assertIn("RUNNING", status_res.stdout)

        # Drop a new .tgz into case_dir while daemon is watching
        bundle = case_dir / "agent_logs.tgz"
        bundle.write_bytes(
            make_tar_bytes(
                {"automation-agent.log.2026-12-01.gz": gzip.compress(b"daemon extracted me\n")},
                "gz",
            )
        )

        extracted_log = case_dir / "agent_logs" / "automation-agent.log.2026-12-01"
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not extracted_log.is_file():
            time.sleep(0.1)

        self.assertTrue(extracted_log.is_file(), "Background daemon did not extract dropped .tgz")
        self.assertEqual(extracted_log.read_bytes(), b"daemon extracted me\n")

        # Check logs subcommand
        logs_res = subprocess.run(
            [sys.executable, script, "--root", str(self.root), "logs", "-n", "20"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(logs_res.returncode, 0)
        self.assertIn("Extracted bundle", logs_res.stdout)

        # Stop daemon
        stop_res = subprocess.run(
            [sys.executable, script, "--root", str(self.root), "stop"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(stop_res.returncode, 0)
        self.assertIn("Stopped background case watcher", stop_res.stdout)

        # Status should now report STOPPED (exit code 1)
        status_after = subprocess.run(
            [sys.executable, script, "--root", str(self.root), "status"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(status_after.returncode, 1)
        self.assertIn("STOPPED", status_after.stdout)


if __name__ == "__main__":
    unittest.main()
