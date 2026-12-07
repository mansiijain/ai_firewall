"""Deployment manifest validation and Docker/k3s/in-process orchestration CLI."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import typer
import yaml
from fastapi.testclient import TestClient
from rich.console import Console
from rich.table import Table

deploy_app = typer.Typer(
    name="deploy",
    help="Validate manifests and manage local Compose, in-process, or k3s deployments.",
    no_args_is_help=True,
)
console = Console()


def _check_dockerfiles(root: Path, errors: list[str], checks: list[dict[str, Any]]) -> None:
    dockerfiles = [
        root / "deploy/docker/Dockerfile.api",
        root / "deploy/docker/Dockerfile.edge-worker",
        root / "deploy/docker/Dockerfile.enforcer",
    ]
    for path in dockerfiles:
        if not path.exists():
            errors.append(f"Missing Dockerfile: {path.as_posix()}")
            checks.append({"artifact": path.as_posix(), "passed": False})
            continue
        text = path.read_text(encoding="utf-8")
        has_user = bool(re.search(r"^USER\s+(?!root\b|0\b|0:0\b)\S+", text, re.MULTILINE))
        has_health = "HEALTHCHECK " in text
        has_readme = "README.md" in text
        uses_latest = bool(re.search(r"^FROM\s+\S+:latest\b", text, re.MULTILINE))
        if not has_user:
            errors.append(f"{path.as_posix()} must define non-root USER")
        if not has_health:
            errors.append(f"{path.as_posix()} must define HEALTHCHECK")
        if not has_readme:
            errors.append(f"{path.as_posix()} must COPY README.md for hatchling wheel build")
        if uses_latest:
            errors.append(f"{path.as_posix()} must pin base image versions (no :latest)")
        checks.append(
            {
                "artifact": path.relative_to(root).as_posix(),
                "passed": has_user and has_health and has_readme and not uses_latest,
            }
        )


def _check_compose(root: Path, errors: list[str], checks: list[dict[str, Any]]) -> None:
    err_start = len(errors)
    compose_path = root / "deploy/compose/docker-compose.yml"
    env_example = root / "deploy/compose/.env.example"
    if not env_example.exists():
        errors.append("Missing deploy/compose/.env.example")
    else:
        ex_text = env_example.read_text(encoding="utf-8")
        if "GRAFANA_PASSWORD=change-me" in ex_text:
            errors.append("deploy/compose/.env.example must leave GRAFANA_PASSWORD empty")

    if not compose_path.exists():
        errors.append("Missing deploy/compose/docker-compose.yml")
        checks.append({"artifact": "deploy/compose/docker-compose.yml", "passed": False})
        return

    raw_text = compose_path.read_text(encoding="utf-8")
    if "dev-admin-change-me" in raw_text or "dev-secops-change-me" in raw_text:
        errors.append("docker-compose.yml must not embed static fallback RBAC credentials")

    try:
        data = yaml.safe_load(raw_text) or {}
    except yaml.YAMLError as exc:
        errors.append(f"Invalid Compose YAML: {exc}")
        checks.append({"artifact": "deploy/compose/docker-compose.yml", "passed": False})
        return

    services = data.get("services", {})
    networks = data.get("networks", {})
    internal_net = networks.get("fogguard-internal", {})
    if not internal_net.get("internal", False):
        errors.append("Compose network fogguard-internal must enforce internal: true")

    for svc_name, svc in services.items():
        if "cap_drop" not in svc or "ALL" not in svc["cap_drop"]:
            errors.append(f"Compose service {svc_name} missing cap_drop: [ALL]")
        if "no-new-privileges:true" not in svc.get("security_opt", []):
            errors.append(f"Compose service {svc_name} missing security_opt no-new-privileges:true")
        if not svc.get("read_only", False):
            errors.append(f"Compose service {svc_name} missing read_only: true")
        for mapping in svc.get("ports", []):
            if not str(mapping).startswith("127.0.0.1:"):
                errors.append(
                    f"Compose service {svc_name} port {mapping} should bind 127.0.0.1 locally"
                )
        image = str(svc.get("image", ""))
        if image.endswith(":latest"):
            errors.append(f"Compose service {svc_name} image {image} must be version-pinned")

    api_env = services.get("fogguard-api", {}).get("environment", {})
    if api_env.get("FOGGUARD_DEFAULT_MODE") != "observe":
        errors.append("fogguard-api must default FOGGUARD_DEFAULT_MODE to observe")

    checks.append(
        {
            "artifact": "deploy/compose/docker-compose.yml",
            "passed": len(errors) == err_start,
        }
    )


def _check_helm(root: Path, errors: list[str], checks: list[dict[str, Any]]) -> None:
    err_start = len(errors)
    chart_dir = root / "deploy/helm/fogguard"
    required = [
        chart_dir / "Chart.yaml",
        chart_dir / "values.yaml",
        chart_dir / ".helmignore",
        chart_dir / "templates/_helpers.tpl",
        chart_dir / "templates/serviceaccount.yaml",
        chart_dir / "templates/deployment-api.yaml",
        chart_dir / "templates/deployment-enforcer.yaml",
        chart_dir / "templates/service-api.yaml",
        chart_dir / "templates/networkpolicy.yaml",
    ]
    for path in required:
        if not path.exists():
            errors.append(f"Missing Helm chart file: {path.relative_to(root).as_posix()}")

    values_path = chart_dir / "values.yaml"
    if values_path.exists():
        try:
            vals = yaml.safe_load(values_path.read_text(encoding="utf-8")) or {}
            if vals.get("enforcement", {}).get("activeMode", True) is not False:
                errors.append("Helm values.yaml enforcement.activeMode must default to false")
            if (
                vals.get("serviceAccount", {}).get("automountServiceAccountToken", True)
                is not False
            ):
                errors.append("Helm values.yaml automountServiceAccountToken must default to false")
            if vals.get("networkPolicy", {}).get("enabled", False) is not True:
                errors.append("Helm values.yaml networkPolicy.enabled must default to true")
        except yaml.YAMLError as exc:
            errors.append(f"Invalid Helm values.yaml: {exc}")

    for dep in ("deployment-api.yaml", "deployment-enforcer.yaml"):
        p = chart_dir / "templates" / dep
        if p.exists():
            txt = p.read_text(encoding="utf-8")
            for required_token in (
                "runAsNonRoot: true",
                "allowPrivilegeEscalation: false",
                "readOnlyRootFilesystem: true",
                "drop:",
                "ALL",
            ):
                if required_token not in txt:
                    errors.append(f"Helm {dep} missing securityContext token: {required_token}")

    api_tpl = chart_dir / "templates/deployment-api.yaml"
    if api_tpl.exists():
        api_txt = api_tpl.read_text(encoding="utf-8")
        if "/healthz" not in api_txt or "/ready" not in api_txt:
            errors.append("Helm deployment-api.yaml must probe /healthz and /ready")
        if 'ternary "enforce" "observe"' not in api_txt:
            errors.append("Helm deployment-api.yaml must map activeMode to enforce/observe")

    enf_tpl = chart_dir / "templates/deployment-enforcer.yaml"
    if enf_tpl.exists():
        enf_txt = enf_tpl.read_text(encoding="utf-8")
        if "NET_ADMIN" in enf_txt and "if .Values.enforcement.activeMode" not in enf_txt:
            errors.append("Helm deployment-enforcer.yaml must gate NET_ADMIN behind activeMode")

    np_tpl = chart_dir / "templates/networkpolicy.yaml"
    if np_tpl.exists():
        np_txt = np_tpl.read_text(encoding="utf-8")
        if "Ingress" not in np_txt or "Egress" not in np_txt:
            errors.append("Helm networkpolicy.yaml must constrain both Ingress and Egress")
        if "k8s-app: kube-dns" not in np_txt:
            errors.append("Helm networkpolicy.yaml must restrict DNS egress to kube-dns")

    checks.append(
        {
            "artifact": "deploy/helm/fogguard",
            "passed": len(errors) == err_start,
        }
    )


def _check_k3s_tf_obs_ci(root: Path, errors: list[str], checks: list[dict[str, Any]]) -> None:
    err_start = len(errors)
    setup_sh = root / "deploy/k3s/setup-k3s-openfaas.sh"
    stack_yml = root / "deploy/k3s/openfaas-stack.yaml"
    smoke_sh = root / "deploy/k3s/failover-smoke.sh"
    for path in (setup_sh, stack_yml, smoke_sh):
        if not path.exists():
            errors.append(f"Missing k3s file: {path.relative_to(root).as_posix()}")
    if setup_sh.exists() and "enforcement.activeMode=false" not in setup_sh.read_text(
        encoding="utf-8"
    ):
        errors.append("k3s setup script must pass --set enforcement.activeMode=false")
    if stack_yml.exists():
        try:
            parsed = yaml.safe_load(stack_yml.read_text(encoding="utf-8")) or {}
            if "fogguard-infer" not in parsed.get("functions", {}):
                errors.append("k3s openfaas-stack.yaml missing fogguard-infer function")
        except yaml.YAMLError as exc:
            errors.append(f"Invalid k3s openfaas-stack.yaml: {exc}")

    for tf_name in ("main.tf", "variables.tf", "outputs.tf"):
        tf_path = root / "deploy/terraform" / tf_name
        if not tf_path.exists():
            errors.append(f"Missing Terraform file: deploy/terraform/{tf_name}")

    obs_files = [
        root / "deploy/observability/prometheus.yml",
        root / "deploy/observability/alert_rules.yml",
        root / "deploy/observability/otel-collector.yaml",
        root / "deploy/observability/grafana-provisioning/datasources/prometheus.yml",
        root / "deploy/observability/grafana-provisioning/dashboards/dashboards.yml",
    ]
    for obs_yml in obs_files:
        if not obs_yml.exists():
            errors.append(f"Missing observability file: {obs_yml.relative_to(root).as_posix()}")
        else:
            try:
                yaml.safe_load(obs_yml.read_text(encoding="utf-8"))
            except yaml.YAMLError as exc:
                errors.append(f"Invalid observability YAML {obs_yml.name}: {exc}")

    dash_json = root / "deploy/observability/grafana-dashboard.json"
    if not dash_json.exists():
        errors.append("Missing deploy/observability/grafana-dashboard.json")
    else:
        try:
            json.loads(dash_json.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid Grafana dashboard JSON: {exc}")

    for wf in (root / ".github/workflows/ci.yml", root / ".github/workflows/nightly.yml"):
        if not wf.exists():
            errors.append(f"Missing GitHub workflow: {wf.relative_to(root).as_posix()}")
        else:
            try:
                yaml.safe_load(wf.read_text(encoding="utf-8"))
            except yaml.YAMLError as exc:
                errors.append(f"Invalid GitHub workflow {wf.name}: {exc}")

    checks.append(
        {
            "artifact": "deploy/k3s + terraform + observability + ci",
            "passed": len(errors) == err_start,
        }
    )


def validate_deployment_manifests(
    root: Path = Path("."),
    report_path: Path | None = Path("artifacts/deploy/validation_report.json"),
) -> dict[str, Any]:
    """Statically validate Docker, Compose, Helm, k3s, Terraform, observability, and CI files."""
    errors: list[str] = []
    checks: list[dict[str, Any]] = []
    skipped_tools: list[str] = []

    _check_dockerfiles(root, errors, checks)
    _check_compose(root, errors, checks)
    _check_helm(root, errors, checks)
    _check_k3s_tf_obs_ci(root, errors, checks)

    docker_bin = shutil.which("docker")
    if docker_bin:
        compose_env = dict(os.environ)
        compose_env.setdefault("GRAFANA_PASSWORD", "ci-manifest-validation-placeholder")
        proc = subprocess.run(  # noqa: S603
            [
                docker_bin,
                "compose",
                "-f",
                str(root / "deploy/compose/docker-compose.yml"),
                "config",
            ],
            capture_output=True,
            text=True,
            env=compose_env,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"docker compose config failed: {proc.stderr.strip()}")
    else:
        skipped_tools.append("docker (not on PATH)")

    helm_bin = shutil.which("helm")
    if helm_bin:
        proc = subprocess.run(  # noqa: S603
            [helm_bin, "lint", str(root / "deploy/helm/fogguard")],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"helm lint failed: {proc.stderr.strip()}")
    else:
        skipped_tools.append("helm (not on PATH)")

    tf_bin = shutil.which("terraform")
    if tf_bin:
        tf_proc = subprocess.run(  # noqa: S603
            [tf_bin, f"-chdir={root / 'deploy/terraform'}", "fmt", "-check"],
            capture_output=True,
            text=True,
            check=False,
        )
        if tf_proc.returncode != 0:
            errors.append(f"terraform fmt -check failed: {tf_proc.stderr.strip()}")
    else:
        skipped_tools.append("terraform (not on PATH)")

    result: dict[str, Any] = {
        "passed": len(errors) == 0,
        "checks": checks,
        "errors": errors,
        "skipped_external_tools": skipped_tools,
    }
    if report_path is not None:
        out_p = root / report_path if not report_path.is_absolute() else report_path
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def run_in_process_demo(
    *,
    work_dir: Path = Path("artifacts/runtime_api"),
    replay_count: int = 10,
    host: str = "127.0.0.1",
    port: int = 8000,
    smoke_only: bool = False,
) -> dict[str, Any]:
    """Run FogGuard demo stack in-process with ASGI smoke verification or live Uvicorn."""
    from fogguard.api.app import create_app

    api_app = create_app(work_dir=work_dir)
    if not smoke_only:
        import uvicorn

        console.print(
            f"[cyan]FogGuard in-process demo live at[/cyan] http://{host}:{port} "
            f"(mode={api_app.state.container.policy.default_mode})"
        )
        uvicorn.run(api_app, host=host, port=port, log_level="info")
        return {"mode": "server_stopped", "host": host, "port": port}

    with TestClient(api_app) as client:
        h = client.get("/healthz")
        r = client.get("/ready")
        rep = client.post(
            "/api/v1/flows/replay",
            json={"count": replay_count, "osmotic_mode": "auto"},
        )
        alerts = client.get("/api/v1/alerts")
        enf = client.get("/api/v1/enforcement/status")
        sec = client.get("/api/v1/security/posture")
        met = client.get("/metrics")
        spa = client.get("/")

    summary = {
        "mode": "in_process_smoke",
        "healthz": h.json(),
        "ready": r.json(),
        "replay_status_code": rep.status_code,
        "replay": rep.json(),
        "alerts_count": len(alerts.json().get("items", [])),
        "enforcement": enf.json(),
        "security_posture": sec.json(),
        "metrics_status_code": met.status_code,
        "dashboard_root_status_code": spa.status_code,
    }
    summary_path = Path("artifacts/deploy/local_demo_summary.json")
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


@deploy_app.command("validate")
def deploy_validate(
    json_output: bool = typer.Option(False, "--json", help="Emit validation report as JSON."),
) -> None:
    """Validate Dockerfiles, Compose, Helm chart, k3s scripts, Terraform, and CI workflows."""
    report = validate_deployment_manifests()
    if json_output:
        typer.echo(json.dumps(report, indent=2))
    else:
        table = Table(title="FogGuard Deployment Manifest Validation")
        table.add_column("Artifact Group", style="cyan")
        table.add_column("Status")
        for c in report["checks"]:
            badge = "[green]PASS[/green]" if c["passed"] else "[red]FAIL[/red]"
            table.add_row(c["artifact"], badge)
        console.print(table)
        if report["skipped_external_tools"]:
            console.print(
                f"[yellow]Skipped external CLIs:[/yellow] "
                f"{', '.join(report['skipped_external_tools'])}"
            )
        for err in report["errors"]:
            console.print(f"[red]ERROR:[/red] {err}")
    if not report["passed"]:
        raise typer.Exit(code=1)


def _write_env_secure(env_file: Path, content: str) -> None:
    env_file.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(os.fspath(env_file), flags, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)
    try:
        os.chmod(env_file, 0o600)
    except OSError:
        pass


@deploy_app.command("local")
def deploy_local(
    in_process: bool = typer.Option(
        False,
        "--in-process",
        help="Run the full FastAPI + SPA demo in-process without Docker.",
    ),
    smoke: bool = typer.Option(
        False,
        "--smoke",
        help="With --in-process, run automated traffic replay + audit verification and exit.",
    ),
    count: int = typer.Option(10, "--count", min=1, max=200),
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8000, "--port"),
) -> None:
    """Launch local Compose demo stack or explicit --in-process demo."""
    if in_process or smoke:
        summary = run_in_process_demo(
            replay_count=count,
            host=host,
            port=port,
            smoke_only=smoke,
        )
        if smoke:
            typer.echo(json.dumps(summary, indent=2))
        return

    docker_bin = shutil.which("docker")
    if not docker_bin:
        console.print(
            "[yellow]Docker daemon is not available on PATH.[/yellow] "
            "Pass [bold]--in-process --smoke[/bold] (or [bold]--in-process[/bold]) "
            "to run the verified local demo without Docker."
        )
        raise typer.Exit(code=2)

    info_proc = subprocess.run([docker_bin, "info"], capture_output=True, text=True, check=False)  # noqa: S603
    if info_proc.returncode != 0:
        console.print(
            "[yellow]Docker CLI found but daemon is not responding.[/yellow] "
            "Start Docker Desktop or pass [bold]--in-process --smoke[/bold]."
        )
        raise typer.Exit(code=2)

    compose_file = Path("deploy/compose/docker-compose.yml")
    env_file = Path("deploy/compose/.env")
    if not env_file.exists():
        ephemeral_pw = secrets.token_urlsafe(16)
        _write_env_secure(env_file, f"GRAFANA_USER=admin\nGRAFANA_PASSWORD={ephemeral_pw}\n")
    up_proc = subprocess.run(  # noqa: S603
        [docker_bin, "compose", "-f", str(compose_file), "up", "-d", "--build"],
        check=False,
    )
    if up_proc.returncode != 0:
        raise typer.Exit(code=up_proc.returncode)

    for _ in range(30):
        try:
            resp = httpx.get("http://127.0.0.1:8000/healthz", timeout=2.0)
            if resp.status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(1)

    try:
        resp = httpx.post(
            "http://127.0.0.1:8000/api/v1/flows/replay",
            json={"count": count, "osmotic_mode": "auto"},
            timeout=15.0,
        )
        console.print("[green]Compose demo ready[/green] -> http://127.0.0.1:8000")
        console.print(resp.text)
    except httpx.HTTPError as exc:
        console.print(f"[yellow]Compose stack started; replay pending:[/yellow] {exc}")


@deploy_app.command("k3s")
def deploy_k3s() -> None:
    """Provision k3s/k3d + OpenFaaS + FogGuard Helm chart using deploy/k3s scripts."""
    missing = [tool for tool in ("bash", "kubectl", "helm") if not shutil.which(tool)]
    if missing:
        console.print(
            f"[yellow]Missing Kubernetes CLI prerequisites on PATH:[/yellow] {', '.join(missing)}"
        )
        raise typer.Exit(code=2)
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    proc = subprocess.run(  # noqa: S603
        [bash_bin, "deploy/k3s/setup-k3s-openfaas.sh"],
        check=False,
    )
    if proc.returncode != 0:
        raise typer.Exit(code=proc.returncode)


@deploy_app.command("down")
def deploy_down() -> None:
    """Tear down local Docker Compose stack cleanly."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        console.print("Docker not on PATH; nothing to tear down.")
        return
    subprocess.run(  # noqa: S603
        [docker_bin, "compose", "-f", "deploy/compose/docker-compose.yml", "down"],
        check=False,
    )
