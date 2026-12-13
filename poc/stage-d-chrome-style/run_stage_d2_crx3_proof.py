#!/usr/bin/env python3
"""Stage D.2 Live End-to-End CRX3 + rb-desktop + CEF 158.0.7 Chrome Style Proof (macOS ARM64):
1. Independently builds a spec-compliant Chromium CRX3 package using system `openssl`
   (ephemeral RSA-2048 developer key + ECDSA P-256 publisher key; zero static secrets!).
2. Verifies cross-implementation compatibility via `rb-cli verify-crx3` (with publisher SHA-256
   pinning) AND confirms 1-byte tamper rejection.
3. Installs the verified CRX3 into a Human profile via `rb-cli install-crx3` (descriptor-pinned
   read-only `0500/0400` store + HMAC-SHA256 lockfile).
4. Generates the verified launch contract via `rb-cli print-launch-plan` (`rb-desktop`), verifying
   both Human (`--load-extension=<verified_store_dir>`) and Agent (`--disable-extensions` + proxy).
5. Launches live `StageDChromeStyle.app` (CEF 158.0.7 + GPUI 0.3.0) with the exact verified
   read-only store directory from `rb-desktop` and asserts live DNR blocking (`ad_server_hits=0`,
   `ok_server_hits=1`, `adBlocked=true`), `host_runtime_style=1(CHROME)`, and per-role Seatbelt!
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
    signed_payload = b"CRX3 SignedData\x00" + struct.pack("<I", len(signed_header_data)) + signed_header_data + zip_bytes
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


def build_dnr_zip_bytes() -> bytes:
    manifest = json.dumps(
        {
            "manifest_version": 3,
            "name": "RB Signed CRX3 MV3 DNR Blocker",
            "version": "1.0.0",
            "permissions": ["declarativeNetRequest"],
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
    with tempfile.NamedTemporaryFile(suffix=".zip") as tf:
        with zipfile.ZipFile(tf.name, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", manifest)
            zf.writestr("rules.json", rules)
        return Path(tf.name).read_bytes()


def run_rb_cli(*cli_args, expect_ok=True):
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
    return json.loads(proc.stdout)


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
        zip_bytes = build_dnr_zip_bytes()
        crx_path, expected_ext_id, pub_hash_hex = build_openssl_crx3(work_dir, zip_bytes)

        # 1. Cross-implementation verify-crx3 (OpenSSL -> RustCrypto) + tamper rejection
        verify_ok = run_rb_cli(
            "verify-crx3", str(crx_path), "--require-publisher-sha256", pub_hash_hex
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

        # 2. Install CRX3 into Human profile store via rb-cli install-crx3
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
        installed_dir = Path(install_res["installed"]["dir"])
        assert installed_dir.is_dir()

        # 3. Prepare verified live launch session for Human & inspect Agent lockdown via rb-desktop
        prepared_human = run_rb_cli(
            "prepare-launch",
            str(profiles_root),
            "human",
            "human-d2",
            "--start-url",
            test_url,
            "--lang",
            "tr",
        )["prepared"]
        human_plan = prepared_human["plan"]
        assert human_plan["runtime_mode"] == "CefChromeStyleNative"
        assert len(human_plan["verified_extension_dirs"]) == 1
        runtime_ext_dir = Path(human_plan["verified_extension_dirs"][0])
        assert runtime_ext_dir != installed_dir, "must launch from per-session materialized dir, not golden store"
        assert runtime_ext_dir.is_dir()
        assert any(a == f"--load-extension={runtime_ext_dir}" for a in human_plan["args"])
        assert not any("--no-sandbox" in a for a in human_plan["args"])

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
        assert agent_plan["verified_extension_dirs"] == []
        assert "--disable-extensions" in agent_plan["args"]
        assert "--proxy-server=http://127.0.0.1:18080" in agent_plan["args"]

        # 4. Live CEF 158.0.7 Chrome Style + GPUI 0.3.0 execution with materialized runtime dir!
        print("=== Stage D.2 Live CEF 158 Chrome Style + Materialized CRX3 Runtime Dir ===", flush=True)
        exp_live = stage_d.run_experiment(
            "chrome-style-crx3-verified",
            "chrome-style",
            test_url,
            state,
            ext_dirs=[runtime_ext_dir],
            wait_for_probe=True,
        )

        # Hard assertions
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

        # 5. Verify Chromium wrote _metadata into ephemeral runtime dir while immutable golden store stays 100% intact!
        chromium_metadata_created = (runtime_ext_dir / "_metadata" / "generated_indexed_rulesets").is_dir()
        assert chromium_metadata_created, "expected Chromium DNR _metadata in materialized runtime dir"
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
            "runtime_cef_version": exp_live["runtime_cef_version"],
            "cargo_gpui_version": resolved_gpui_version,
            "openssl_to_rustcrypto_crx3_verify": {
                "extension_id": expected_ext_id,
                "verified_proof_count": len(verify_ok["verified"]["verified_proofs"]),
                "algorithms": [p["algorithm"] for p in verify_ok["verified"]["verified_proofs"]],
                "publisher_policy_enforced": True,
                "tamper_rejected": tamper_res["ok"] is False,
                "tamper_error": tamper_res["error"],
            },
            "rb_desktop_launch_plans": {
                "human_runtime_mode": human_plan["runtime_mode"],
                "human_verified_extension_count": len(human_plan["verified_extension_dirs"]),
                "human_has_load_extension_flag": any(
                    a.startswith("--load-extension=") for a in human_plan["args"]
                ),
                "chromium_dnr_metadata_isolated_in_runtime_dir": chromium_metadata_created,
                "golden_store_intact_post_cef_exit": post_run_plan["verified_extension_dirs"] == [str(installed_dir)],
                "agent_disable_extensions": "--disable-extensions" in agent_plan["args"],
                "agent_proxy_bound": "--proxy-server=http://127.0.0.1:18080" in agent_plan["args"],
            },
            "live_cef_crx3_experiment": exp_live,
        }
        OUT_FILE.write_text(json.dumps(out, indent=2) + "\n")
        print(f"Saved Stage D.2 evidence to {OUT_FILE}", flush=True)
        print("ALL STAGE D.2 LIVE CRX3 + RB-DESKTOP + CEF 158 CHROME STYLE ASSERTIONS PASSED!", flush=True)
    finally:
        httpd.shutdown()
        # Restore writable permissions on read-only staged dirs before cleanup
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
