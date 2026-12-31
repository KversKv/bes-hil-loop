#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Structured error taxonomy, stable error codes, and diagnostic triage rules.

Implements P1-02 (14 fault categories + diagnostic priority chain) and P1-06
error contract fields (`code`, `category`, `message`, `retryable`,
`safe_to_retry`, `recommended_action`, `allow_firmware_change`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Ordered diagnostic triage priority chain (P1-02)
DIAGNOSTIC_ORDER: tuple[str, ...] = (
    "TRANSPORT",
    "AUTH",
    "DEVICE",
    "POWER",
    "FLASH",
    "BOOT",
    "UART",
    "I2C",
    "CAPTURE",
    "MEASUREMENT",
    "FIRMWARE",
    "WORKSPACE",
    "SAFETY",
    "BUDGET",
)

CATEGORIES = frozenset(DIAGNOSTIC_ORDER)


@dataclass(frozen=True)
class FaultSpec:
    code: str
    category: str
    default_message: str
    possible_causes: tuple[str, ...]
    required_evidence: tuple[str, ...]
    recommended_action: str
    auto_recover_allowed: bool
    retryable: bool
    safe_to_retry: bool
    max_retries: int
    allow_firmware_change: bool
    stop_condition: str


FAULT_CATALOG: dict[str, FaultSpec] = {
    # TRANSPORT
    "E_TRANSPORT_UNREACHABLE": FaultSpec(
        code="E_TRANSPORT_UNREACHABLE",
        category="TRANSPORT",
        default_message="Cannot reach Windows Lab Bridge",
        possible_causes=(
            "win_lab_bridge.py is not running on Windows",
            "SSH RemoteForward tunnel disconnected or wrong per-user port",
            "Linux sshd_config AllowTcpForwarding disables -R",
        ),
        required_evidence=("bridge_url", "transport_error", "ssh_tunnel_status"),
        recommended_action="Verify win_lab_bridge.py is running on 127.0.0.1:<PORT> and SSH RemoteForward is active.",
        auto_recover_allowed=False,
        retryable=True,
        safe_to_retry=True,
        max_retries=2,
        allow_firmware_change=False,
        stop_condition="Bridge unreachable after retries",
    ),
    "E_TRANSPORT_TIMEOUT": FaultSpec(
        code="E_TRANSPORT_TIMEOUT",
        category="TRANSPORT",
        default_message="HTTP request to bridge timed out with unknown side-effect outcome",
        possible_causes=(
            "SSH tunnel stalled during a long hardware operation",
            "Bridge completed operation but response was lost",
            "Hardware CLI hung on Windows",
        ),
        required_evidence=("operation_id", "idempotency_key", "bridge_op_status"),
        recommended_action="Query operation status via `op-status --operation-id <id>` and verify real hardware state BEFORE retrying.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Side-effect outcome cannot be verified",
    ),
    "E_TRANSPORT_PROTOCOL": FaultSpec(
        code="E_TRANSPORT_PROTOCOL",
        category="TRANSPORT",
        default_message="Invalid or incompatible transport protocol response",
        possible_causes=("Bridge version mismatch", "Non-JSON response from proxy/other service on port"),
        required_evidence=("http_status", "response_snippet"),
        recommended_action="Verify Bridge version and per-user port isolation.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Protocol incompatibility",
    ),
    # AUTH
    "E_AUTH_UNAUTHORIZED": FaultSpec(
        code="E_AUTH_UNAUTHORIZED",
        category="AUTH",
        default_message="Bridge authentication failed (401 Unauthorized)",
        possible_causes=(
            "Bearer token mismatch between Linux and Windows",
            "Another user on shared Linux server bound the same loopback port",
        ),
        required_evidence=("bridge_url", "http_status"),
        recommended_action="Verify shared token and pick a unique per-user port in ~/.bes_hil_bridge.port.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Authentication failure",
    ),
    "E_AUTH_APPROVAL_REQUIRED": FaultSpec(
        code="E_AUTH_APPROVAL_REQUIRED",
        category="AUTH",
        default_message="Operation exceeds approved Stage 0 scope or lacks valid approval",
        possible_causes=("Approval missing or expired", "Requested action outside Stage 0 authorization"),
        required_evidence=("approval_status", "requested_operation"),
        recommended_action="Obtain explicit user approval in Stage 0 for this hardware operation.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Missing or expired user authorization",
    ),
    "E_AUTH_POLICY_DENIED": FaultSpec(
        code="E_AUTH_POLICY_DENIED",
        category="AUTH",
        default_message="Hardware security policy denied this command or parameter",
        possible_causes=(
            "High-risk operation blocked (eFuse/OTP, erase-chip, raw dldtool, arbitrary I2C write)",
            "Disallowed argument, path traversal, or out-of-range voltage/GPIO",
        ),
        required_evidence=("policy_reason", "rejected_args"),
        recommended_action="Fix arguments to comply with board profile and hardware security policy.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Policy violation",
    ),
    # DEVICE
    "E_DEVICE_NOT_FOUND": FaultSpec(
        code="E_DEVICE_NOT_FOUND",
        category="DEVICE",
        default_message="Required hardware device not detected",
        possible_causes=("USB disconnected or VDI USB redirection dropped", "Driver not installed", "COM port renumbered"),
        required_evidence=("doctor_output", "device_list"),
        recommended_action="Run `bes_hil_runner.py doctor` and verify physical USB cables / VDI redirection.",
        auto_recover_allowed=False,
        retryable=True,
        safe_to_retry=True,
        max_retries=1,
        allow_firmware_change=False,
        stop_condition="Device missing after re-check",
    ),
    "E_DEVICE_IDENTITY_MISMATCH": FaultSpec(
        code="E_DEVICE_IDENTITY_MISMATCH",
        category="DEVICE",
        default_message="Connected device identity does not match bound board profile / lease",
        possible_causes=("Wrong PPK2 or CH9114F serial connected", "USB device swapped or COM port renumbered"),
        required_evidence=("expected_identity", "actual_identity"),
        recommended_action="Verify physical wiring and re-run `doctor` before re-binding board profile.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Device identity mismatch",
    ),
    "E_DEVICE_BUSY": FaultSpec(
        code="E_DEVICE_BUSY",
        category="DEVICE",
        default_message="Hardware device or COM port is locked or busy",
        possible_causes=(
            "Another HIL run holds the hardware lease",
            "Another serial monitor, GUI tool, or orphaned dldtool.exe holds the COM port",
        ),
        required_evidence=("lease_info", "port_error"),
        recommended_action="Close external serial monitors, terminate any leftover dldtool.exe holding the COM port, or wait for the active hardware lease to release.",
        auto_recover_allowed=False,
        retryable=True,
        safe_to_retry=True,
        max_retries=2,
        allow_firmware_change=False,
        stop_condition="Resource busy after backoff",
    ),
    "E_DEVICE_LEASE_INVALID": FaultSpec(
        code="E_DEVICE_LEASE_INVALID",
        category="DEVICE",
        default_message="Hardware lease missing, expired, or fencing token stale",
        possible_causes=("Lease TTL expired", "Emergency stop revoked lease", "Stale process attempted hardware access"),
        required_evidence=("lease_id", "fencing_token", "current_lease"),
        recommended_action="Stop immediately; verify hardware safe state and acquire a fresh lease via `resume` or `lease acquire`.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Stale or expired lease",
    ),
    # POWER
    "E_POWER_CONTROL_FAILED": FaultSpec(
        code="E_POWER_CONTROL_FAILED",
        category="POWER",
        default_message="PPK II power control failed",
        possible_causes=("PPK2 USB disconnect", "PPK2 port busy", "Invalid voltage/mode"),
        required_evidence=("ppk2_output", "requested_vdd_mv"),
        recommended_action="Check PPK2 connection and run `doctor`; verify physical Vsys state manually if power-off failed.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Power control failure",
    ),
    "E_POWER_ABNORMAL": FaultSpec(
        code="E_POWER_ABNORMAL",
        category="POWER",
        default_message="Abnormal DUT current or power condition detected",
        possible_causes=("Short circuit or high current draw exceeding board limit", "Back-powering via UART/I2C"),
        required_evidence=("measured_current_ma", "board_max_current_ma"),
        recommended_action="Trigger emergency-stop immediately and inspect hardware wiring and current draw.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Abnormal power / over-current",
    ),
    # FLASH
    "E_FLASH_INTEGRITY_MISMATCH": FaultSpec(
        code="E_FLASH_INTEGRITY_MISMATCH",
        category="FLASH",
        default_message="Firmware artifact SHA-256 verification failed before flashing",
        possible_causes=("Staged firmware was altered after upload", "Corrupted transfer or stale SMB file"),
        required_evidence=("expected_sha256", "actual_sha256", "artifact_id"),
        recommended_action="Re-upload firmware binary and verify SHA-256 before flashing.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Artifact tamper or corruption",
    ),
    "E_FLASH_SYNC_TIMEOUT": FaultSpec(
        code="E_FLASH_SYNC_TIMEOUT",
        category="FLASH",
        default_message="BootROM SYNC handshake timed out during flash",
        possible_causes=(
            "PWRON polarity/pin/level jumper incorrect",
            "Vsys discharge time too short",
            "UART0 TX/RX not crossed or loose GND",
        ),
        required_evidence=("dldtool_state", "pwron_result", "ppk2_steps"),
        recommended_action="Verify PWRON polarity/pin, discharge_ms, and UART0 TX/RX wiring before retrying flash.",
        auto_recover_allowed=True,
        retryable=True,
        safe_to_retry=False,
        max_retries=2,
        allow_firmware_change=False,
        stop_condition="SYNC failed across max_flash_attempts",
    ),
    "E_FLASH_FAILED": FaultSpec(
        code="E_FLASH_FAILED",
        category="FLASH",
        default_message="Firmware flashing or verification failed",
        possible_causes=("Programmer mismatch", "UART signal integrity / baud rate too high", "Flash verify error"),
        required_evidence=("dldtool_returncode", "dldtool_tail", "programmer"),
        recommended_action="Check programmer*.bin match, lower --pgm-rate (e.g. 460800), and inspect dldtool log.",
        auto_recover_allowed=True,
        retryable=True,
        safe_to_retry=False,
        max_retries=2,
        allow_firmware_change=False,
        stop_condition="Flash failed across max_flash_attempts",
    ),
    # BOOT
    "E_BOOT_PMU_OFF_SUSPECTED": FaultSpec(
        code="E_BOOT_PMU_OFF_SUSPECTED",
        category="BOOT",
        default_message="Chip appears to be in PMU-OFF standby rather than booted",
        possible_causes=(
            "PPK2 source mode power-cycled Vsys without subsequent PWRON 100 ms pulse",
            "PWRON polarity or CH9114F voltage jumper mismatch",
            "PWRON pulsed before Vsys stabilized",
        ),
        required_evidence=("boot_evidence", "pwron_boot", "current_summary"),
        recommended_action="DO NOT edit firmware yet. Verify PWRON pulse (100 ms, polarity, pin) occurred after Vsys stabilized.",
        auto_recover_allowed=True,
        retryable=True,
        safe_to_retry=False,
        max_retries=1,
        allow_firmware_change=False,
        stop_condition="Boot still unconfirmed after PWRON check",
    ),
    "E_BOOT_NOT_CONFIRMED": FaultSpec(
        code="E_BOOT_NOT_CONFIRMED",
        category="BOOT",
        default_message="Insufficient multi-modal evidence to confirm firmware booted",
        possible_causes=("No boot current spike, no UART log, no GPIO marker, no periodic activity"),
        required_evidence=("boot_status", "evidence_items"),
        recommended_action="Collect additional boot evidence (UART log on confirmed LOG_COM, GPIO marker, or I2C detect) before judging firmware.",
        auto_recover_allowed=False,
        retryable=True,
        safe_to_retry=False,
        max_retries=1,
        allow_firmware_change=False,
        stop_condition="Boot remains unconfirmed",
    ),
    # UART
    "E_UART_PORT_UNCONFIRMED": FaultSpec(
        code="E_UART_PORT_UNCONFIRMED",
        category="UART",
        default_message="Refused to probe unconfirmed UART COM port",
        possible_causes=("COM port not declared in Stage 0 board profile / approval"),
        required_evidence=("requested_port", "allowed_ports"),
        recommended_action="Use ONLY the exact DL_COM / LOG_COM confirmed in Stage 0; never guess COM ports.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Unconfirmed COM port",
    ),
    "E_UART_CAPTURE_FAILED": FaultSpec(
        code="E_UART_CAPTURE_FAILED",
        category="UART",
        default_message="UART serial-peek failed",
        possible_causes=("Port busy", "Wrong baud rate or DEBUG_PORT mismatch"),
        required_evidence=("port", "baud", "stderr"),
        recommended_action="Verify port exclusivity, DEBUG_PORT wiring match, and chip boot state.",
        auto_recover_allowed=False,
        retryable=True,
        safe_to_retry=True,
        max_retries=1,
        allow_firmware_change=False,
        stop_condition="UART capture failed",
    ),
    # I2C
    "E_I2C_ACCESS_FAILED": FaultSpec(
        code="E_I2C_ACCESS_FAILED",
        category="I2C",
        default_message="USB-I2C access failed or DUT did not respond",
        possible_causes=("CH341PAR driver missing", "Main-die in deep sleep (0x11 unreachable)", "Wiring/pull-up issue"),
        required_evidence=("i2c_output", "driver_check_required"),
        recommended_action="Run `i2c-reg doctor` or wake DUT via PWRON if only PMU responds.",
        auto_recover_allowed=False,
        retryable=True,
        safe_to_retry=True,
        max_retries=1,
        allow_firmware_change=False,
        stop_condition="I2C bus/driver unavailable",
    ),
    # CAPTURE
    "E_CAPTURE_FAILED": FaultSpec(
        code="E_CAPTURE_FAILED",
        category="CAPTURE",
        default_message="PPK II waveform capture failed",
        possible_causes=("PPK2 USB drop", "Invalid capture arguments", "Disk space low"),
        required_evidence=("ppk2_output",),
        recommended_action="Inspect PPK2 error and USB stability before retrying capture.",
        auto_recover_allowed=True,
        retryable=True,
        safe_to_retry=True,
        max_retries=2,
        allow_firmware_change=False,
        stop_condition="Capture failed across max_capture_attempts",
    ),
    # MEASUREMENT
    "E_MEASUREMENT_INVALID": FaultSpec(
        code="E_MEASUREMENT_INVALID",
        category="MEASUREMENT",
        default_message="Measurement failed quality/completeness validation (cannot be used for PASS or firmware blame)",
        possible_causes=(
            "USB stream gaps/dropped samples (valid_i_coverage_pct below contract)",
            "Insufficient complete work cycles or steady-state window",
            "Startup transient contamination or saturation",
            "Mock/simulation data presented for real acceptance",
        ),
        required_evidence=("quality_checks", "measurement_contract"),
        recommended_action="Re-capture with stable USB/VDI link and adequate duration; do NOT modify firmware based on invalid data.",
        auto_recover_allowed=True,
        retryable=True,
        safe_to_retry=True,
        max_retries=2,
        allow_firmware_change=False,
        stop_condition="Repeated invalid measurement environment",
    ),
    # FIRMWARE
    "E_FIRMWARE_BUILD_FAILED": FaultSpec(
        code="E_FIRMWARE_BUILD_FAILED",
        category="FIRMWARE",
        default_message="Firmware compilation failed",
        possible_causes=("Syntax/linker error", "Missing toolchain PATH or wrong build flags"),
        required_evidence=("build_cmd", "returncode", "build_log"),
        recommended_action="Inspect compiler error log and fix source/build configuration within budget.",
        auto_recover_allowed=True,
        retryable=True,
        safe_to_retry=True,
        max_retries=3,
        allow_firmware_change=True,
        stop_condition="Exceeded max_build_attempts or repeated identical build failure",
    ),
    "E_FIRMWARE_ACCEPTANCE_FAILED": FaultSpec(
        code="E_FIRMWARE_ACCEPTANCE_FAILED",
        category="FIRMWARE",
        default_message="Valid hardware measurement did not meet Stage 0 acceptance criteria",
        possible_causes=("Firmware timing/sleep/frequency/power logic deviates from target specification"),
        required_evidence=("acceptance_checks", "boot_status", "measurement_quality"),
        recommended_action="Form a concrete engineering hypothesis from waveform/logs and iterate firmware within budget.",
        auto_recover_allowed=True,
        retryable=True,
        safe_to_retry=True,
        max_retries=5,
        allow_firmware_change=True,
        stop_condition="Exceeded max_iterations or max_no_improvement_iterations",
    ),
    # WORKSPACE
    "E_WORKSPACE_DIRTY_DEBUG": FaultSpec(
        code="E_WORKSPACE_DIRTY_DEBUG",
        category="WORKSPACE",
        default_message="Uncleaned temporary debug instrumentation blocks Stage 6 acceptance",
        possible_causes=("Debug Instrumentation Manifest still has uncleaned entries or temporary DEBUG_PORT override active",),
        required_evidence=("manifest_status", "uncleaned_entries"),
        recommended_action="Complete Stage 5 cleanup of all temporary debug instrumentation and verify manifest before Stage 6.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=True,
        stop_condition="Debug instrumentation not cleanly removed",
    ),
    "E_WORKSPACE_STATE_INVALID": FaultSpec(
        code="E_WORKSPACE_STATE_INVALID",
        category="WORKSPACE",
        default_message="Illegal workflow state transition or invalid run state",
        possible_causes=("Attempted to skip mandatory gate", "Idempotency key reused with conflicting parameters"),
        required_evidence=("current_stage", "target_stage", "gate_errors"),
        recommended_action="Satisfy prerequisite gates or inspect `status` before continuing.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Illegal state transition",
    ),
    # SAFETY
    "E_SAFETY_EMERGENCY_STOP": FaultSpec(
        code="E_SAFETY_EMERGENCY_STOP",
        category="SAFETY",
        default_message="Emergency stop activated; hardware operations quarantined",
        possible_causes=("User or supervisor invoked emergency-stop", "Max power-on duration or heartbeat timeout exceeded"),
        required_evidence=("emergency_stop_record", "safe_state_verification"),
        recommended_action="Verify physical hardware safety, clear quarantine explicitly after inspection.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Hardware quarantined",
    ),
    "E_SAFETY_UNSAFE_UNKNOWN": FaultSpec(
        code="E_SAFETY_UNSAFE_UNKNOWN",
        category="SAFETY",
        default_message="Hardware safe power-off / pin-release state could NOT be confirmed (UNSAFE_UNKNOWN)",
        possible_causes=("PPK2 power-off command failed or timed out", "CH9114F Hi-Z release failed"),
        required_evidence=("power_off_result", "pin_release_result"),
        recommended_action="MANUAL INTERVENTION REQUIRED: Physically inspect and disconnect DUT Vsys power and CH9114F GPIO wires immediately.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Manual physical safety inspection required",
    ),
    # BUDGET
    "E_BUDGET_EXHAUSTED": FaultSpec(
        code="E_BUDGET_EXHAUSTED",
        category="BUDGET",
        default_message="Autonomous execution budget or convergence limit reached",
        possible_causes=(
            "Exceeded max_total_runtime_s / max_iterations / max_build_attempts / max_flash_attempts / max_capture_attempts / max_power_on_s / max_modified_files",
            "Repeated identical failure or no improvement across iterations",
        ),
        required_evidence=("budget_usage", "failure_history"),
        recommended_action="Execute safe power-off, review final report, and consult user before extending budget.",
        auto_recover_allowed=False,
        retryable=False,
        safe_to_retry=False,
        max_retries=0,
        allow_firmware_change=False,
        stop_condition="Execution budget exhausted",
    ),
}


def make_error(
    code: str,
    message: str | None = None,
    *,
    details: dict[str, Any] | None = None,
    recommended_action: str | None = None,
) -> dict[str, Any]:
    """Build a P1-06 compliant structured error dict."""
    spec = FAULT_CATALOG.get(code)
    if spec is None:
        return {
            "code": code,
            "category": "TRANSPORT",
            "message": message or code,
            "retryable": False,
            "safe_to_retry": False,
            "max_retries": 0,
            "auto_recover_allowed": False,
            "recommended_action": recommended_action or "Inspect logs and run doctor.",
            "allow_firmware_change": False,
            "stop_condition": "Unknown error",
            "details": details or {},
        }
    return {
        "code": spec.code,
        "category": spec.category,
        "message": message or spec.default_message,
        "retryable": spec.retryable,
        "safe_to_retry": spec.safe_to_retry,
        "max_retries": spec.max_retries,
        "auto_recover_allowed": spec.auto_recover_allowed,
        "recommended_action": recommended_action or spec.recommended_action,
        "allow_firmware_change": spec.allow_firmware_change,
        "possible_causes": list(spec.possible_causes),
        "required_evidence": list(spec.required_evidence),
        "stop_condition": spec.stop_condition,
        "details": details or {},
    }


def classify_cli_failure(skill: str, text: str, returncode: int | None = None) -> dict[str, Any]:
    """Classify a raw sub-skill error string into a structured fault dict."""
    low = (text or "").lower()
    if (
        "access is denied" in low
        or "createfile failed with error 5" in low
        or "permissionerror" in low
        or "拒绝访问" in low
        or "port busy" in low
        or "in use" in low
    ):
        return make_error("E_DEVICE_BUSY", text)
    if "not found" in low or "no ppk2" in low or "no ch9114f" in low or "no device" in low:
        return make_error("E_DEVICE_NOT_FOUND", text)
    if "waiting_sync" in low or ("sync" in low and "timeout" in low):
        return make_error("E_FLASH_SYNC_TIMEOUT", text)
    if skill == "bes-download":
        if "programming failed" in low or (returncode is not None and returncode != 0):
            return make_error("E_FLASH_FAILED", text)
    if skill == "ppk2-debug":
        if "power" in low:
            return make_error("E_POWER_CONTROL_FAILED", text)
        return make_error("E_CAPTURE_FAILED", text)
    if skill in ("i2c-reg", "bes-chip-debug"):
        return make_error("E_I2C_ACCESS_FAILED", text)
    return make_error("E_DEVICE_NOT_FOUND", text or f"{skill} failed (rc={returncode})")


class HILRuntimeError(Exception):
    """Typed exception carrying a P1-06 structured error dict."""

    def __init__(
        self,
        code: str,
        message: str | None = None,
        *,
        details: dict[str, Any] | None = None,
        recommended_action: str | None = None,
        http_status: int = 400,
    ) -> None:
        self.error_dict = make_error(
            code,
            message,
            details=details,
            recommended_action=recommended_action,
        )
        self.http_status = http_status
        super().__init__(self.error_dict["message"])
