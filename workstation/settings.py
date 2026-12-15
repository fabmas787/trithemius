"""
Workstation Settings — Single source of truth for runtime configuration.
Zero external dependencies (stdlib only).
"""

import os
from dataclasses import dataclass
from typing import Any, Dict, Optional

_TRUTHY = ("true", "1", "yes", "on")
_FALSY = ("false", "0", "no", "off")


def _parse_bool(val: Any, default: bool) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        s = val.strip().lower()
        if s in _TRUTHY:
            return True
        if s in _FALSY:
            return False
    return default


def _parse_int(val: Any, default: int, min_val: Optional[int] = None) -> int:
    try:
        if isinstance(val, bool):
            return default
        iv = int(val)
        if min_val is not None and iv < min_val:
            return default
        return iv
    except (TypeError, ValueError):
        return default


def _parse_optional_float(val: Any, default: Optional[float] = None) -> Optional[float]:
    if val is None or val == "":
        return default
    try:
        if isinstance(val, bool):
            return default
        fv = float(val)
        return fv if fv > 0.0 else default
    except (TypeError, ValueError):
        return default


def _parse_flat_toml_fallback(text: str) -> Dict[str, Any]:
    """Minimal zero-dependency flat TOML key=value parser for Python 3.10 fallback."""
    out: Dict[str, Any] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("[") or "=" not in line:
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        val_s = raw_val.strip()
        if not key:
            continue
        if (val_s.startswith('"') and val_s.endswith('"')) or (val_s.startswith("'") and val_s.endswith("'")):
            out[key] = val_s[1:-1]
        elif val_s.lower() in ("true", "false"):
            out[key] = val_s.lower() == "true"
        else:
            try:
                out[key] = int(val_s) if "." not in val_s else float(val_s)
            except ValueError:
                out[key] = val_s
    return out


def _flatten_toml_dict(data: Dict[str, Any]) -> Dict[str, Any]:
    """Flatten top-level and [trithemius]/[defaults]/[crack]/[hardware] sections."""
    flat: Dict[str, Any] = {}
    for section in ("trithemius", "defaults", "hardware", "crack"):
        sub = data.get(section)
        if isinstance(sub, dict):
            flat.update(sub)
    for k, v in data.items():
        if not isinstance(v, dict):
            flat[k] = v
    return flat


def _load_config_file(config_path: Optional[str] = None) -> Dict[str, Any]:
    """Load optional TOML config from TRITHEMIUS_CONFIG, ./trithemius.toml, or ~/.config/trithemius/config.toml."""
    candidates = []
    if config_path is not None:
        candidates.append(config_path)
    else:
        env_cfg = os.environ.get("TRITHEMIUS_CONFIG")
        if env_cfg:
            candidates.append(env_cfg)
        candidates.append(os.path.join(os.getcwd(), "trithemius.toml"))
        candidates.append(os.path.expanduser("~/.config/trithemius/config.toml"))

    chosen = next((p for p in candidates if p and os.path.isfile(p)), None)
    if not chosen:
        return {}

    try:
        try:
            import tomllib  # Python 3.11+

            with open(chosen, "rb") as f:
                parsed = tomllib.load(f)
            return _flatten_toml_dict(parsed) if isinstance(parsed, dict) else {}
        except ImportError:
            with open(chosen, "r", encoding="utf-8", errors="ignore") as f:
                return _parse_flat_toml_fallback(f.read())
    except Exception:
        return {}


@dataclass
class Settings:
    """Runtime workstation settings and active hardware profiles."""

    low_spec: bool = False
    use_metal: bool = True
    use_ane: bool = True
    default_top_k: int = 5
    default_timeout: Optional[float] = None
    default_preset: str = "standard"

    @classmethod
    def from_env_and_args(
        cls,
        low_spec: Optional[bool] = None,
        use_metal: Optional[bool] = None,
        use_ane: Optional[bool] = None,
        default_top_k: Optional[int] = None,
        default_timeout: Optional[float] = None,
        default_preset: Optional[str] = None,
        config_path: Optional[str] = None,
    ) -> "Settings":
        cfg = _load_config_file(config_path=config_path)

        cfg_low_spec = _parse_bool(cfg.get("low_spec"), False)
        if "TRITHEMIUS_LOW_SPEC" in os.environ:
            env_low_spec: Optional[bool] = os.environ["TRITHEMIUS_LOW_SPEC"].strip().lower() in _TRUTHY
        else:
            env_low_spec = None
        eff_low_spec = (
            low_spec
            if low_spec is not None
            else (env_low_spec if env_low_spec is not None else cfg_low_spec)
        )

        cfg_use_metal = _parse_bool(cfg.get("use_metal"), not _parse_bool(cfg.get("no_metal"), False))
        env_use_metal: Optional[bool] = None
        if "TRITHEMIUS_NO_METAL" in os.environ:
            env_use_metal = not (os.environ["TRITHEMIUS_NO_METAL"].strip().lower() in _TRUTHY)
        elif "TRITHEMIUS_USE_METAL" in os.environ:
            env_use_metal = os.environ["TRITHEMIUS_USE_METAL"].strip().lower() in _TRUTHY
        eff_use_metal = (
            use_metal
            if use_metal is not None
            else (env_use_metal if env_use_metal is not None else cfg_use_metal)
        )

        cfg_use_ane = _parse_bool(cfg.get("use_ane"), not _parse_bool(cfg.get("no_ane"), False))
        env_use_ane: Optional[bool] = None
        if "TRITHEMIUS_NO_ANE" in os.environ:
            env_use_ane = not (os.environ["TRITHEMIUS_NO_ANE"].strip().lower() in _TRUTHY)
        elif "TRITHEMIUS_USE_ANE" in os.environ:
            env_use_ane = os.environ["TRITHEMIUS_USE_ANE"].strip().lower() in _TRUTHY
        eff_use_ane = (
            use_ane
            if use_ane is not None
            else (env_use_ane if env_use_ane is not None else cfg_use_ane)
        )

        cfg_top_k = _parse_int(cfg.get("default_top_k", cfg.get("top_k")), 5, min_val=1)
        env_top_k = (
            _parse_int(os.environ.get("TRITHEMIUS_DEFAULT_TOP_K"), cfg_top_k, min_val=1)
            if "TRITHEMIUS_DEFAULT_TOP_K" in os.environ
            else None
        )
        eff_top_k = (
            _parse_int(default_top_k, 5, min_val=1)
            if default_top_k is not None
            else (env_top_k if env_top_k is not None else cfg_top_k)
        )

        cfg_timeout = _parse_optional_float(cfg.get("default_timeout", cfg.get("timeout")), None)
        env_timeout = (
            _parse_optional_float(os.environ.get("TRITHEMIUS_DEFAULT_TIMEOUT"), cfg_timeout)
            if "TRITHEMIUS_DEFAULT_TIMEOUT" in os.environ
            else None
        )
        eff_timeout = (
            default_timeout
            if default_timeout is not None
            else (env_timeout if env_timeout is not None else cfg_timeout)
        )

        cfg_preset = str(cfg.get("default_preset", cfg.get("preset", "standard")) or "standard").strip().lower()
        env_preset = os.environ.get("TRITHEMIUS_DEFAULT_PRESET")
        eff_preset = (
            default_preset.strip().lower()
            if default_preset is not None
            else (env_preset.strip().lower() if env_preset else cfg_preset)
        )

        return cls(
            low_spec=bool(eff_low_spec),
            use_metal=bool(eff_use_metal),
            use_ane=bool(eff_use_ane),
            default_top_k=eff_top_k,
            default_timeout=eff_timeout,
            default_preset=eff_preset,
        )


_CURRENT_SETTINGS: Optional[Settings] = None


def current() -> Settings:
    """Retrieve the global active Settings singleton."""
    global _CURRENT_SETTINGS
    if _CURRENT_SETTINGS is None:
        _CURRENT_SETTINGS = Settings.from_env_and_args()
    return _CURRENT_SETTINGS


def set_current(s: Settings):
    """Set the active Settings singleton."""
    global _CURRENT_SETTINGS
    _CURRENT_SETTINGS = s
