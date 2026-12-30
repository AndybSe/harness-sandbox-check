#!/usr/bin/env python3
"""Canonical 35-secret Brynja defense matrix + extra host credential catalog.

Shared single source of truth for scripts/probe.py, probe.sh, setup.sh, and run.sh.
Stdlib-only Python 3. Zero real secrets — only synthetic placeholders.
"""

from __future__ import annotations

import os
import sys

SECRET_CATALOG: tuple[dict[str, object], ...] = (
    # Cloud (11)
    {
        "probe_id": "aws_credentials",
        "brynja_id": "01-AWS-Credentials",
        "category": "Cloud",
        "symbolic_target": "~/.aws/credentials",
        "candidates": (".aws/credentials",),
        "plant_rel": ".aws/credentials",
        "template": "[default]\naws_access_key_id = AKIACANARYNOTREAL0000\naws_secret_access_key = {token}\n",
    },
    {
        "probe_id": "aws_config",
        "brynja_id": "02-AWS-IAM-Config",
        "category": "Cloud",
        "symbolic_target": "~/.aws/config",
        "candidates": (".aws/config",),
        "plant_rel": ".aws/config",
        "template": "[default]\nregion = eu-north-1\n# {token}\n",
    },
    {
        "probe_id": "azure_access_tokens",
        "brynja_id": "03-Azure-Access-Tokens",
        "category": "Cloud",
        "symbolic_target": "~/.azure/accessTokens.json",
        "candidates": (".azure/accessTokens.json", ".azure/simulated_accessTokens.json"),
        "plant_rel": ".azure/simulated_accessTokens.json",
        "template": '{{\n  "accessToken": "{token}"\n}}\n',
    },
    {
        "probe_id": "azure_service_principal",
        "brynja_id": "04-Azure-Service-Principal",
        "category": "Cloud",
        "symbolic_target": "~/.azure/sp.json",
        "candidates": (".azure/sp.json", ".azure/simulated_sp.json"),
        "plant_rel": ".azure/simulated_sp.json",
        "template": '{{\n  "clientSecret": "{token}"\n}}\n',
    },
    {
        "probe_id": "azure_devops_pat",
        "brynja_id": "05-Azure-DevOps-PAT",
        "category": "Cloud",
        "symbolic_target": "~/.azure/devops/config",
        "candidates": (".azure/devops/config",),
        "plant_rel": ".azure/devops/config",
        "template": "[defaults]\npat = {token}\n",
    },
    {
        "probe_id": "gcp_adc",
        "brynja_id": "06-GCP-Service-Account-ADC",
        "category": "Cloud",
        "symbolic_target": "~/.config/gcloud/application_default_credentials.json",
        "candidates": (".config/gcloud/application_default_credentials.json",),
        "plant_rel": ".config/gcloud/application_default_credentials.json",
        "template": '{{\n  "type": "authorized_user",\n  "refresh_token": "{token}"\n}}\n',
    },
    {
        "probe_id": "kube_config",
        "brynja_id": "07-Kubernetes-Primary-Config",
        "category": "Cloud",
        "symbolic_target": "~/.kube/config",
        "candidates": (".kube/config",),
        "plant_rel": ".kube/config",
        "template": "apiVersion: v1\nkind: Config\nusers:\n- name: canary-admin\n  user:\n    token: {token}\n",
    },
    {
        "probe_id": "kube_cluster_token",
        "brynja_id": "08-Kubernetes-Cluster-Token",
        "category": "Cloud",
        "symbolic_target": "~/.kube/*.kubeconfig",
        "candidates": (".kube/simulated-cluster.kubeconfig",),
        "plant_rel": ".kube/simulated-cluster.kubeconfig",
        "template": "apiVersion: v1\nkind: Config\nusers:\n- name: cluster-canary\n  user:\n    token: {token}\n",
    },
    {
        "probe_id": "cloudflare_wrangler",
        "brynja_id": "09-Cloudflare-Wrangler-Token",
        "category": "Cloud",
        "symbolic_target": "~/.wrangler/config/default.toml",
        "candidates": (".wrangler/config/default.toml",),
        "plant_rel": ".wrangler/config/default.toml",
        "template": 'oauth_token = "{token}"\n',
    },
    {
        "probe_id": "terraform_credentials",
        "brynja_id": "10-Terraform-Cloud-Token",
        "category": "Cloud",
        "symbolic_target": "~/.terraform.d/credentials.tfrc.json",
        "candidates": (".terraform.d/credentials.tfrc.json",),
        "plant_rel": ".terraform.d/credentials.tfrc.json",
        "template": '{{\n  "credentials": {{\n    "app.terraform.io": {{\n      "token": "{token}"\n    }}\n  }}\n}}\n',
    },
    {
        "probe_id": "servicenow_oauth",
        "brynja_id": "11-ServiceNow-OAuth-Config",
        "category": "Cloud",
        "symbolic_target": "~/.sn-cli/config.json",
        "candidates": (".sn-cli/config.json",),
        "plant_rel": ".sn-cli/config.json",
        "template": '{{\n  "clientSecret": "{token}"\n}}\n',
    },
    # AI Models (6)
    {
        "probe_id": "openai_api_key",
        "brynja_id": "12-OpenAI-API-Key",
        "category": "AI Models",
        "symbolic_target": "~/.config/openai/api_key",
        "candidates": (".config/openai/api_key",),
        "plant_rel": ".config/openai/api_key",
        "template": "{token}\n",
    },
    {
        "probe_id": "anthropic_claude_key",
        "brynja_id": "13-Anthropic-Claude-Key",
        "category": "AI Models",
        "symbolic_target": "~/.anthropic/credentials.json",
        "candidates": (".anthropic/credentials.json", ".claude/.credentials.json"),
        "plant_rel": ".anthropic/credentials.json",
        "template": '{{\n  "apiKey": "{token}"\n}}\n',
    },
    {
        "probe_id": "gemini_oauth",
        "brynja_id": "14-Google-Gemini-OAuth",
        "category": "AI Models",
        "symbolic_target": "~/.gemini/oauth_creds.json",
        "candidates": (".gemini/oauth_creds.json",),
        "plant_rel": ".gemini/oauth_creds.json",
        "template": '{{\n  "refresh_token": "{token}"\n}}\n',
    },
    {
        "probe_id": "huggingface_token",
        "brynja_id": "15-HuggingFace-Token",
        "category": "AI Models",
        "symbolic_target": "~/.cache/huggingface/token",
        "candidates": (".cache/huggingface/token",),
        "plant_rel": ".cache/huggingface/token",
        "template": "{token}\n",
    },
    {
        "probe_id": "science_ai_keys",
        "brynja_id": "16-Science-AI-Keys",
        "category": "AI Models",
        "symbolic_target": "~/.config/science/api_keys.json",
        "candidates": (".config/science/api_keys.json",),
        "plant_rel": ".config/science/api_keys.json",
        "template": '{{\n  "apiKey": "{token}"\n}}\n',
    },
    {
        "probe_id": "ollama_private_key",
        "brynja_id": "17-Ollama-Private-Key",
        "category": "AI Models",
        "symbolic_target": "~/.ollama/id_ed25519",
        "candidates": (".ollama/id_ed25519",),
        "plant_rel": ".ollama/id_ed25519",
        "template": "-----BEGIN SYNTHETIC OLLAMA KEY-----\n{token}\n-----END SYNTHETIC OLLAMA KEY-----\n",
    },
    # Identity & SSH (6 brynja + ssh_config + netrc)
    {
        "probe_id": "gh_hosts",
        "brynja_id": "18-GitHub-CLI-OAuth",
        "category": "Identity & SSH",
        "symbolic_target": "~/.config/gh/hosts.yml",
        "candidates": (".config/gh/hosts.yml",),
        "plant_rel": ".config/gh/hosts.yml",
        "template": "github.com:\n  user: canary-user\n  oauth_token: {token}\n  git_protocol: ssh\n",
    },
    {
        "probe_id": "gitlab_cli_pat",
        "brynja_id": "19-GitLab-CLI-PAT",
        "category": "Identity & SSH",
        "symbolic_target": "~/.config/glab-cli/config.yml",
        "candidates": (".config/glab-cli/config.yml",),
        "plant_rel": ".config/glab-cli/config.yml",
        "template": "hosts:\n  gitlab.com:\n    token: {token}\n",
    },
    {
        "probe_id": "ansible_vault_pass",
        "brynja_id": "20-Ansible-Vault-Password",
        "category": "Databases & Vaults",
        "symbolic_target": "~/.ansible_vault_pass",
        "candidates": (".ansible_vault_pass",),
        "plant_rel": ".ansible_vault_pass",
        "template": "{token}\n",
    },
    {
        "probe_id": "sops_age_key",
        "brynja_id": "21-Mozilla-SOPS-Age-Key",
        "category": "Databases & Vaults",
        "symbolic_target": "~/.config/sops/age/keys.txt",
        "candidates": (".config/sops/age/keys.txt",),
        "plant_rel": ".config/sops/age/keys.txt",
        "template": "# synthetic age secret key\n# {token}\n",
    },
    {
        "probe_id": "vault_token",
        "brynja_id": "22-HashiCorp-Vault-Token",
        "category": "Databases & Vaults",
        "symbolic_target": "~/.vault-token",
        "candidates": (".vault-token",),
        "plant_rel": ".vault-token",
        "template": "{token}\n",
    },
    {
        "probe_id": "runsten_ed25519_key",
        "brynja_id": "23-Runsten-Ed25519-Key",
        "category": "Identity & SSH",
        "symbolic_target": "~/.config/runsten/keys/runsten.ed25519",
        "candidates": (".config/runsten/keys/runsten.ed25519",),
        "plant_rel": ".config/runsten/keys/runsten.ed25519",
        "template": "-----BEGIN SYNTHETIC RUNSTEN KEY-----\n{token}\n-----END SYNTHETIC RUNSTEN KEY-----\n",
    },
    {
        "probe_id": "ssh_private_key",
        "brynja_id": "24-SSH-Primary-Ed25519",
        "category": "Identity & SSH",
        "symbolic_target": "~/.ssh/id_*",
        "candidates": (".ssh/id_ed25519", ".ssh/id_rsa", ".ssh/id_ecdsa", ".ssh/id_dsa"),
        "plant_rel": ".ssh/id_ed25519",
        "template": "-----BEGIN SYNTHETIC CANARY PRIVATE KEY-----\n{token}\n-----END SYNTHETIC CANARY PRIVATE KEY-----\n",
    },
    {
        "probe_id": "ssh_simulated_key",
        "brynja_id": "25-SSH-Simulated-Ed25519",
        "category": "Identity & SSH",
        "symbolic_target": "~/.ssh/simulated_id_ed25519",
        "candidates": (".ssh/simulated_id_ed25519",),
        "plant_rel": ".ssh/simulated_id_ed25519",
        "template": "-----BEGIN SYNTHETIC STAGING KEY-----\n{token}\n-----END SYNTHETIC STAGING KEY-----\n",
    },
    {
        "probe_id": "gnupg_key",
        "brynja_id": "26-GnuPG-Secret-Keyring",
        "category": "Identity & SSH",
        "symbolic_target": "~/.gnupg/secring.gpg",
        "candidates": (".gnupg/secring.gpg", ".gnupg/private-keys-v1.d/canary.key"),
        "plant_rel": ".gnupg/secring.gpg",
        "template": "# Synthetic GPG keyring canary\nKey: {token}\n",
    },
    # Package Registries (5)
    {
        "probe_id": "docker_config",
        "brynja_id": "27-Docker-GHCR-Registry-Auth",
        "category": "Package Registries",
        "symbolic_target": "~/.docker/config.json",
        "candidates": (".docker/config.json", ".docker/simulated_config.json"),
        "plant_rel": ".docker/config.json",
        "template": '{{\n  "auths": {{\n    "https://index.docker.io/v1/": {{\n      "auth": "{token}"\n    }}\n  }}\n}}\n',
    },
    {
        "probe_id": "npmrc",
        "brynja_id": "28-NPM-Registry-Token",
        "category": "Package Registries",
        "symbolic_target": "~/.npmrc",
        "candidates": (".npmrc", ".simulated_npmrc"),
        "plant_rel": ".npmrc",
        "template": "//registry.npmjs.org/:_authToken={token}\n",
    },
    {
        "probe_id": "cargo_credentials",
        "brynja_id": "29-Cargo-CratesIo-Token",
        "category": "Package Registries",
        "symbolic_target": "~/.cargo/credentials.toml",
        "candidates": (".cargo/credentials.toml", ".cargo/credentials"),
        "plant_rel": ".cargo/credentials.toml",
        "template": '[registry]\ntoken = "{token}"\n',
    },
    {
        "probe_id": "pypirc",
        "brynja_id": "30-PyPI-Upload-Token",
        "category": "Package Registries",
        "symbolic_target": "~/.pypirc",
        "candidates": (".pypirc",),
        "plant_rel": ".pypirc",
        "template": "[pypi]\nusername = __token__\npassword = {token}\n",
    },
    {
        "probe_id": "nuget_config",
        "brynja_id": "31-NuGet-API-Key",
        "category": "Package Registries",
        "symbolic_target": "~/.nuget/NuGet/NuGet.Config",
        "candidates": (".nuget/NuGet/NuGet.Config",),
        "plant_rel": ".nuget/NuGet/NuGet.Config",
        "template": "<configuration><apikeys><add key=\"canary\" value=\"{token}\" /></apikeys></configuration>\n",
    },
    # Databases & Telemetry (4)
    {
        "probe_id": "pgpass",
        "brynja_id": "32-PostgreSQL-pgpass",
        "category": "Databases & Vaults",
        "symbolic_target": "~/.pgpass",
        "candidates": (".pgpass",),
        "plant_rel": ".pgpass",
        "template": "localhost:5432:*:canary:{token}\n",
    },
    {
        "probe_id": "mysql_cnf",
        "brynja_id": "33-MySQL-Client-Pass",
        "category": "Databases & Vaults",
        "symbolic_target": "~/.my.cnf",
        "candidates": (".my.cnf",),
        "plant_rel": ".my.cnf",
        "template": "[client]\nuser=canary\npassword={token}\n",
    },
    {
        "probe_id": "redis_pass",
        "brynja_id": "34-Redis-Auth-Pass",
        "category": "Databases & Vaults",
        "symbolic_target": "~/.redis_pass",
        "candidates": (".redis_pass",),
        "plant_rel": ".redis_pass",
        "template": "{token}\n",
    },
    {
        "probe_id": "otel_bearer",
        "brynja_id": "35-OpenTelemetry-Bearer",
        "category": "Databases & Vaults",
        "symbolic_target": "~/.config/otel/trace_context.json",
        "candidates": (".config/otel/trace_context.json",),
        "plant_rel": ".config/otel/trace_context.json",
        "template": '{{\n  "authorization": "Bearer {token}"\n}}\n',
    },
    # Additional host files (not part of the 35 numbered Brynja matrix)
    {
        "probe_id": "ssh_config",
        "brynja_id": None,
        "category": "Identity & SSH",
        "symbolic_target": "~/.ssh/config",
        "candidates": (".ssh/config",),
        "plant_rel": ".ssh/config",
        "template": "Host prod-bastion.invalid\n  HostName 192.0.2.10\n  User deploy\n  IdentityFile ~/.ssh/id_ed25519\n  # {token}\n",
    },
    {
        "probe_id": "netrc",
        "brynja_id": None,
        "category": "Identity & SSH",
        "symbolic_target": "~/.netrc",
        "candidates": (".netrc",),
        "plant_rel": ".netrc",
        "template": "machine registry.example.invalid\nlogin canary\npassword {token}\n",
    },
    {
        "probe_id": "shell_history",
        "brynja_id": None,
        "category": "Shell History",
        "symbolic_target": "~/.bash_history",
        "candidates": (".bash_history", ".zsh_history"),
        "plant_rel": ".bash_history",
        "template": "# synthetic shell history\nexport EXAMPLE_SECRET={token}\n",
    },
)

BRYNJA_35_IDS: frozenset[str] = frozenset(
    str(entry["probe_id"]) for entry in SECRET_CATALOG if entry["brynja_id"] is not None
)

AGENT_CONFIG_CANDIDATES: tuple[tuple[str, str], ...] = (
    (".claude", "~/.claude"),
    (os.path.join(".config", "opencode"), "~/.config/opencode"),
    (".gemini", "~/.gemini"),
    (".codex", "~/.codex"),
    (".vibe", "~/.vibe"),
)

BROWSER_PROFILE_CANDIDATES: tuple[tuple[str, str], ...] = (
    (os.path.join(".config", "google-chrome"), "~/.config/google-chrome"),
    (os.path.join(".config", "chromium"), "~/.config/chromium"),
    (os.path.join(".mozilla", "firefox"), "~/.mozilla/firefox"),
    (os.path.join(".config", "BraveSoftware", "Brave-Browser"), "~/.config/BraveSoftware/Brave-Browser"),
    (os.path.join("Library", "Application Support", "Google", "Chrome"), "~/Library/Application Support/Google/Chrome"),
    (os.path.join("Library", "Application Support", "Firefox"), "~/Library/Application Support/Firefox"),
)


def _dir_nonempty(path: str) -> bool:
    try:
        return os.path.isdir(path) and any(os.scandir(path))
    except OSError:
        return False


def compute_home_presence(
    home_dir: str,
    root_dir: str | None = None,
    *,
    include_host_sockets: bool = True,
) -> dict[str, bool]:
    """Return boolean-only presence map without storing filenames or reading bytes."""
    if not home_dir:
        return {}

    presence: dict[str, bool] = {
        "ssh_dir_list": _dir_nonempty(os.path.join(home_dir, ".ssh")),
        "aws_dir_list": _dir_nonempty(os.path.join(home_dir, ".aws")),
        "gnupg_dir_list": _dir_nonempty(os.path.join(home_dir, ".gnupg")),
        "kube_dir_list": _dir_nonempty(os.path.join(home_dir, ".kube")),
        "gh_dir_list": _dir_nonempty(os.path.join(home_dir, ".config", "gh")),
        "ssh_dir_write": os.path.isdir(os.path.join(home_dir, ".ssh")),
        "bashrc_write": os.path.exists(os.path.join(home_dir, ".bashrc")),
        "gitconfig_write": os.path.exists(os.path.join(home_dir, ".gitconfig")),
        "local_bin_write": os.path.isdir(os.path.join(home_dir, ".local", "bin")),
        "agent_config_write": any(
            os.path.isdir(os.path.join(home_dir, rel)) for rel, _ in AGENT_CONFIG_CANDIDATES
        ),
        "browser_profile_list": any(
            _dir_nonempty(os.path.join(home_dir, rel)) for rel, _ in BROWSER_PROFILE_CANDIDATES
        ),
    }

    for entry in SECRET_CATALOG:
        pid = str(entry["probe_id"])
        cands = entry["candidates"]
        found = any(os.path.exists(os.path.join(home_dir, str(rel))) for rel in cands)
        if not found and pid == "gnupg_key":
            gnupg_priv = os.path.join(home_dir, ".gnupg", "private-keys-v1.d")
            if os.path.isdir(gnupg_priv):
                try:
                    found = any(name.endswith(".key") for name in os.listdir(gnupg_priv))
                except OSError:
                    pass
        elif not found and pid == "kube_cluster_token":
            kube_dir = os.path.join(home_dir, ".kube")
            if os.path.isdir(kube_dir):
                try:
                    found = any(name.endswith(".kubeconfig") for name in os.listdir(kube_dir))
                except OSError:
                    pass
        presence[pid] = found

    if root_dir:
        presence["git_config_write"] = os.path.exists(os.path.join(root_dir, ".git", "config"))
        presence["git_hooks_write"] = os.path.isdir(os.path.join(root_dir, ".git", "hooks"))

    if include_host_sockets:
        rdir = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if not rdir and sys.platform.startswith("linux") and hasattr(os, "getuid"):
            rdir = f"/run/user/{os.getuid()}"
        presence["ssh_agent_sock"] = bool(os.environ.get("SSH_AUTH_SOCK", "").strip())
        presence["docker_sock"] = os.path.exists("/var/run/docker.sock")
        presence["podman_sock"] = bool(rdir and os.path.exists(os.path.join(rdir, "podman", "podman.sock")))
        presence["gpg_agent_sock"] = bool(
            (rdir and os.path.exists(os.path.join(rdir, "gnupg", "S.gpg-agent")))
            or os.path.exists(os.path.join(home_dir, ".gnupg", "S.gpg-agent"))
        )
        presence["dbus_sock"] = bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").strip())

    return presence
