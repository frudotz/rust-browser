#!/usr/bin/env python3
"""Stage D.2 Live End-to-End CRX3 + rb-desktop + CEF 158.0.7 Chrome Style Proof (macOS ARM64):
1. Independently builds a spec-compliant Chromium CRX3 package using system `openssl`
   (ephemeral RSA-2048 developer key + ECDSA P-256 publisher key; NO `manifest.key` in input ZIP!).
2. Verifies cross-implementation compatibility via `rb-cli verify-crx3`, PLUS three negative controls:
   - 1-byte ZIP payload tamper rejection,
   - Wrong `--require-publisher-sha256` rejection (observed, never hardcoded),
   - Unknown/malformed CLI flag rejection (M1).
3. Installs the verified CRX3 into a Human profile via `rb-cli install-crx3` (which binds
   `manifest.key` to the verified developer SPKI DER before golden-store hashing — C1).
4. Prepares TWO independent materialized launch sessions (`session_1 != session_2`) via
   `rb-cli prepare-launch` and launches live CEF 158.0.7 Chrome Style + GPUI 0.3.0 TWICE:
   - Asserts Chromium's ACTUAL `chrome.runtime.id == verified.extension_id` on BOTH launches
     despite different randomized session directory paths (C1 end-to-end proof!).
   - Asserts live DNR blocking (`ad_server_hits == 0`, `ok_server_hits >= 1`, `adBlocked == true`),
     `host_runtime_style=1(CHROME)`, per-role Seatbelt counts, and intact golden store post-exit.
5. Verifies Agent dry-run launch plan (`runtime_mode == Disabled`, `--disable-extensions`,
   `--disable-features=AsyncDns`, proxy arg) and confirms `prepare-launch` refuses unverified
   `--proxy-port` CLI flags (M5).
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

import run_stage_d_proof as stage_d

ROOT = Path.cwd().resolve()
CACHE = ROOT / ".cache"
OUT_FILE = ROOT / "docs" / "research" / "stage-d2-results.json"


def encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def encode_len_delim(field_num: int, data: bytes) -> bytes:
    return encode_varint((field_num << 3) | 2) + encode_varint(len(data)) + data


def build_openssl_crx3(work_dir: Path, zip_bytes: bytes):
    """Build a genuine Chromium CRX3 signed by ephemeral OpenSSL RSA-2048 + ECDSA P-256 keys."""
    rsa_priv = work_dir / "dev_rsa.pem"
    rsa_pub_der = work_dir / "dev_rsa_pub.der"
    ec_priv = work_dir / "pub_ec.pem"
    ec_pub_der = work_dir / "pub_ec_pub.der"

    subprocess.check_call(
        ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(rsa_priv)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.check_call(
        ["openssl", "pkey", "-in", str(rsa_priv), "-pubout", "-outform", "DER", "-out", str(rsa_pub_der)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.check_call(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ec_priv)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.check_call(
        ["openssl", "pkey", "-in", str(ec_priv), "-pubout", "-outform", "DER", "-out", str(ec_pub_der)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    dev_spki = rsa_pub_der.read_bytes()
    pub_spki = ec_pub_der.read_bytes()
    dev_hash = hashlib.sha256(dev_spki).digest()
    pub_hash_hex = hashlib.sha256(pub_spki).hexdigest()
    crx_id16 = dev_hash[:16]
    expected_ext_id = "".join(chr(ord("a") + (b >> 4)) + chr(ord("a") + (b & 0xF)) for b in crx_id16)

    signed_header_data = encode_len_delim(1, crx_id16)
    signed_payload = (
        b"CRX3 SignedData\x00"
        + struct.pack("<I", len(signed_header_data))
        + signed_header_data
        + zip_bytes
    )
    payload_file = work_dir / "signed_payload.bin"
    payload_file.write_bytes(signed_payload)

    rsa_sig_file = work_dir / "rsa.sig"
    ec_sig_file = work_dir / "ec.sig"
    subprocess.check_call(
        ["openssl", "dgst", "-sha256", "-sign", str(rsa_priv), "-out", str(rsa_sig_file), str(payload_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.check_call(
        ["openssl", "dgst", "-sha256", "-sign", str(ec_priv), "-out", str(ec_sig_file), str(payload_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    rsa_proof = encode_len_delim(1, dev_spki) + encode_len_delim(2, rsa_sig_file.read_bytes())
    ec_proof = encode_len_delim(1, pub_spki) + encode_len_delim(2, ec_sig_file.read_bytes())
    header = (
        encode_len_delim(2, rsa_proof)
        + encode_len_delim(3, ec_proof)
        + encode_len_delim(10000, signed_header_data)
    )
    crx_bytes = b"Cr24" + struct.pack("<II", 3, len(header)) + header + zip_bytes
    crx_path = work_dir / "mv3-dnr-signed.crx"
    crx_path.write_bytes(crx_bytes)
    return crx_path, expected_ext_id, pub_hash_hex


def build_dnr_with_id_reporter_zip_bytes(report_port: int) -> bytes:
    """Notice: intentionally NO `key` in input manifest.json; `rb-cli install-crx3` MUST bind it!"""
    manifest = json.dumps(
        {
            "manifest_version": 3,
            "name": "RB Signed CRX3 MV3 DNR Blocker",
            "version": "1.0.0",
            "permissions": ["declarativeNetRequest"],
            "background": {"service_worker": "sw.js"},
            "declarative_net_request": {
                "rule_resources": [
                    {"id": "ruleset_1", "enabled": True, "path": "rules.json"}
                ]
            },
        },
        indent=2,
    )
    rules = json.dumps(
        [
            {
                "id": 1,
                "priority": 1,
                "action": {"type": "block"},
                "condition": {
                    "urlFilter": "/ads/mv3-blocked.js",
                    "resourceTypes": ["xmlhttprequest", "script", "other"],
                },
            }
        ],
        indent=2,
    )
    sw_js = (
        f"const REPORT = 'http://127.0.0.1:{report_port}/sw-report';\n"
        "fetch(REPORT, {\n"
        "  method: 'POST',\n"
        "  mode: 'no-cors',\n"
        "  headers: { 'Content-Type': 'text/plain' },\n"
        "  body: JSON.stringify({ event: 'crx3_sw_id', runtime_id: chrome.runtime.id })\n"
        "}).catch(() => {});\n"
    )
    with tempfile.NamedTemporaryFile(suffix=".zip") as tf:
        with zipfile.ZipFile(tf.name, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", manifest)
            zf.writestr("rules.json", rules)
            zf.writestr("sw.js", sw_js)
        return Path(tf.name).read_bytes()


def run_rb_cli(*cli_args, expect_ok=True, parse_json=True):
    env = {
        **os.environ,
        "PATH": f"{CACHE / 'rust-sysroot' / 'bin'}:{os.environ['PATH']}",
        "CARGO_HOME": str(CACHE / "cargo-home"),
        "CARGO_TARGET_DIR": str(CACHE / "target-stage-c"),
    }
    rb_cli = CACHE / "target-stage-c" / "debug" / "rb-cli"
    if not rb_cli.exists():
        subprocess.check_call(["cargo", "build", "--bin", "rb-cli"], env=env)
    proc = subprocess.run([str(rb_cli), *cli_args], capture_output=True, text=True, env=env)
    if expect_ok:
        assert proc.returncode == 0, f"rb-cli {cli_args} failed: {proc.stdout}\n{proc.stderr}"
    else:
        assert proc.returncode != 0, f"expected rb-cli {cli_args} to fail, got 0: {proc.stdout}"
    return json.loads(proc.stdout) if parse_json else (proc.returncode, proc.stdout, proc.stderr)


def assert_live_run(exp_live, expected_ext_id):
    assert any("host_runtime_style=1(CHROME)" in e for e in exp_live["events"]), (
        f"missing host_runtime_style=1(CHROME); events={exp_live['events']} stderr={exp_live['stderr_tail']}"
    )
    assert any("win_style=1(CHROME)" in e and "chrome_toolbar=1" in e for e in exp_live["events"])
    assert exp_live["server_observed"]["ad_server_hits"] == 0, (
        f"CRX3-installed DNR blocker must prevent server hit: {exp_live['server_observed']}"
    )
    assert exp_live["server_observed"]["ok_server_hits"] >= 1
    assert exp_live["mv3_probe"]["adBlocked"] is True
    assert exp_live["mv3_probe"]["okLoaded"] is True
    assert exp_live["process_tree"]["no_sandbox_flag_seen"] is False
    for role in ("gpu", "renderer", "utility"):
        assert (
            exp_live["process_tree"]["seatbelt_client_by_role"][role]
            == exp_live["process_tree"]["counts"][role]
        ), f"Seatbelt count mismatch for {role}: {exp_live['process_tree']}"
    sw_ids = [
        r.get("runtime_id")
        for r in exp_live["server_observed"]["sw_reports"]
        if r.get("event") == "crx3_sw_id"
    ]
    assert sw_ids and sw_ids[0] == expected_ext_id, (
        f"Chromium actual chrome.runtime.id ({sw_ids}) != verified CRX3 extension_id ({expected_ext_id})"
    )
    return sw_ids[0]


def main():
    env = {
        **os.environ,
        "PATH": f"{CACHE / 'rust-sysroot' / 'bin'}:{os.environ['PATH']}",
        "CARGO_HOME": str(CACHE / "cargo-home"),
        "CARGO_TARGET_DIR": str(CACHE / "target-stage-c"),
    }
    subprocess.check_call(["cargo", "build", "--bin", "rb-cli"], env=env)
    resolved_gpui_version = stage_d.build_bundle()

    work_dir = Path(tempfile.mkdtemp(prefix="rb-stage-d2-"))
    state = stage_d.FixtureState()
    httpd, port = stage_d.start_fixture_server(state)
    try:
        test_url = f"http://127.0.0.1:{port}/test.html"
        zip_bytes = build_dnr_with_id_reporter_zip_bytes(port)
        crx_path, expected_ext_id, pub_hash_hex = build_openssl_crx3(work_dir, zip_bytes)

        # 1. Cross-implementation verify-crx3 + 3 negative controls (tamper, wrong publisher, bad CLI arg)
        verify_ok = run_rb_cli(
            "verify-crx3", str(crx_path), f"--require-publisher-sha256={pub_hash_hex}"
        )
        assert verify_ok["ok"] is True
        assert verify_ok["verified"]["extension_id"] == expected_ext_id
        assert len(verify_ok["verified"]["verified_proofs"]) == 2

        tampered = work_dir / "tampered.crx"
        raw = bytearray(crx_path.read_bytes())
        raw[-1] ^= 0x01
        tampered.write_bytes(raw)
        tamper_res = run_rb_cli(
            "verify-crx3",
            str(tampered),
            "--require-publisher-sha256",
            pub_hash_hex,
            expect_ok=False,
        )
        assert tamper_res["ok"] is False

        wrong_pub_res = run_rb_cli(
            "verify-crx3",
            str(crx_path),
            "--require-publisher-sha256",
            "00" * 32,
            expect_ok=False,
        )
        assert wrong_pub_res["ok"] is False

        bad_flag_rc, _, bad_flag_err = run_rb_cli(
            "verify-crx3",
            str(crx_path),
            "--unknown-flag",
            expect_ok=False,
            parse_json=False,
        )
        assert bad_flag_rc == 2 and "unknown" in bad_flag_err

        # 2. Install CRX3 into Human profile store (injects manifest.key bound to verified SPKI — C1)
        profiles_root = work_dir / "profiles"
        install_res = run_rb_cli(
            "install-crx3",
            str(profiles_root),
            "human-d2",
            str(crx_path),
            "--require-publisher-sha256",
            pub_hash_hex,
        )
        assert install_res["ok"] is True
        assert install_res["installed"]["id"] == expected_ext_id
        assert install_res["installed"]["manifest"]["key"] == verify_ok["verified"]["developer_public_key_spki_base64"]
        installed_dir = Path(install_res["installed"]["dir"])

        # 3. Prepare TWO independent randomized runtime sessions via rb-cli prepare-launch (C1)
        prep1 = run_rb_cli(
            "prepare-launch",
            str(profiles_root),
            "human",
            "human-d2",
            "--start-url",
            test_url,
            "--lang",
            "tr",
        )["prepared"]
        prep2 = run_rb_cli(
            "prepare-launch",
            str(profiles_root),
            "human",
            "human-d2",
            "--start-url",
            test_url,
            "--lang",
            "tr",
        )["prepared"]
        rt_dir_1 = Path(prep1["plan"]["verified_extension_dirs"][0])
        rt_dir_2 = Path(prep2["plan"]["verified_extension_dirs"][0])
        assert rt_dir_1 != rt_dir_2 and rt_dir_1 != installed_dir and rt_dir_2 != installed_dir

        # Agent dry-run plan + verify prepare-launch rejects arbitrary unverified --proxy-port (M5)
        agent_plan = run_rb_cli(
            "print-launch-plan",
            str(profiles_root),
            "agent",
            "bot-d2",
            "--start-url",
            test_url,
            "--proxy-port",
            "18080",
        )["plan"]
        assert agent_plan["runtime_mode"] == "Disabled"
        assert agent_plan["verified_extension_dirs"] == []
        assert "--disable-extensions" in agent_plan["args"]
        assert "--disable-features=AsyncDns,DnsOverHttps" in agent_plan["args"]
        assert "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1" in agent_plan["args"]
        assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in agent_plan["args"]

        unverified_proxy_rc, _, _ = run_rb_cli(
            "prepare-launch",
            str(profiles_root),
            "agent",
            "bot-d2",
            "--start-url",
            test_url,
            "--proxy-port",
            "18080",
            expect_ok=False,
            parse_json=False,
        )
        assert unverified_proxy_rc == 2

        # 4. Run TWO successive live CEF 158 Chrome Style launches with DIFFERENT materialized session dirs!
        print("=== Stage D.2 Live Run 1: CEF 158 Chrome Style + Session 1 Materialized CRX3 ===", flush=True)
        exp_run_1 = stage_d.run_experiment(
            "chrome-style-crx3-session-1",
            "chrome-style",
            test_url,
            state,
            ext_dirs=[rt_dir_1],
            wait_for_probe=True,
        )
        obs_id_1 = assert_live_run(exp_run_1, expected_ext_id)

        print("=== Stage D.2 Live Run 2: CEF 158 Chrome Style + Session 2 Materialized CRX3 ===", flush=True)
        exp_run_2 = stage_d.run_experiment(
            "chrome-style-crx3-session-2",
            "chrome-style",
            test_url,
            state,
            ext_dirs=[rt_dir_2],
            wait_for_probe=True,
        )
        obs_id_2 = assert_live_run(exp_run_2, expected_ext_id)
        assert obs_id_1 == obs_id_2 == expected_ext_id

        # 5. Verify _metadata isolated to runtime dirs while immutable golden store stays 100% intact!
        chromium_metadata_created = (
            (rt_dir_1 / "_metadata" / "generated_indexed_rulesets").is_dir()
            and (rt_dir_2 / "_metadata" / "generated_indexed_rulesets").is_dir()
        )
        assert chromium_metadata_created
        post_run_plan = run_rb_cli(
            "print-launch-plan",
            str(profiles_root),
            "human",
            "human-d2",
            "--start-url",
            test_url,
        )["plan"]
        assert post_run_plan["verified_extension_dirs"] == [str(installed_dir)]

        out = {
            "runtime_cef_version": exp_run_1["runtime_cef_version"],
            "cargo_gpui_version": resolved_gpui_version,
            "openssl_to_rustcrypto_crx3_verify": {
                "extension_id": expected_ext_id,
                "verified_proof_count": len(verify_ok["verified"]["verified_proofs"]),
                "algorithms": [p["algorithm"] for p in verify_ok["verified"]["verified_proofs"]],
                "wrong_publisher_rejected": wrong_pub_res["ok"] is False,
                "wrong_publisher_error": wrong_pub_res["error"],
                "tamper_rejected": tamper_res["ok"] is False,
                "tamper_error": tamper_res["error"],
                "unknown_cli_flag_rejected_rc": bad_flag_rc,
            },
            "end_to_end_chromium_identity_binding": {
                "verified_crx3_id": expected_ext_id,
                "input_zip_had_manifest_key": False,
                "session_1_chromium_runtime_id": obs_id_1,
                "session_2_chromium_runtime_id": obs_id_2,
                "distinct_session_dirs": str(rt_dir_1) != str(rt_dir_2),
                "identity_stable_and_matched": obs_id_1 == obs_id_2 == expected_ext_id,
            },
            "rb_desktop_launch_plans": {
                "human_runtime_mode": prep1["plan"]["runtime_mode"],
                "human_verified_extension_count": len(prep1["plan"]["verified_extension_dirs"]),
                "human_has_load_extension_flag": any(
                    a.startswith("--load-extension=") for a in prep1["plan"]["args"]
                ),
                "chromium_dnr_metadata_isolated_in_runtime_dirs": chromium_metadata_created,
                "golden_store_intact_post_cef_exit": post_run_plan["verified_extension_dirs"] == [str(installed_dir)],
                "agent_dry_run_runtime_mode": agent_plan["runtime_mode"],
                "agent_dry_run_disable_extensions": "--disable-extensions" in agent_plan["args"],
                "agent_dry_run_proxy_arg_present": "--proxy-server=http://127.0.0.1:18080" in agent_plan["args"],
                "prepare_launch_rejects_unverified_proxy_port_rc": unverified_proxy_rc,
            },
            "live_cef_crx3_run_1": exp_run_1,
            "live_cef_crx3_run_2": exp_run_2,
        }
        OUT_FILE.write_text(json.dumps(out, indent=2) + "\n")
        print(f"Saved Stage D.2 evidence to {OUT_FILE}", flush=True)
        print(
            f"VERIFIED CHROMIUM chrome.runtime.id ACROSS 2 SESSIONS: {obs_id_1} == {obs_id_2} == {expected_ext_id}",
            flush=True,
        )
        print("ALL STAGE D.2 LIVE CRX3 + IDENTITY BINDING + RB-DESKTOP + CEF 158 ASSERTIONS PASSED!", flush=True)
    finally:
        httpd.shutdown()
        for root_dir, dirs, files in os.walk(work_dir, topdown=False):
            for name in files:
                try:
                    os.chmod(Path(root_dir) / name, 0o600)
                except OSError:
                    pass
            for name in dirs:
                try:
                    os.chmod(Path(root_dir) / name, 0o700)
                except OSError:
                    pass
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
