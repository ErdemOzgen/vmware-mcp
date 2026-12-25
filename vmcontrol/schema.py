"""The same closed schemas drive MCP discovery and actual dispatch."""

from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, create_model, model_validator

Id = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$")]
FileId = Annotated[
    str, Field(min_length=1, max_length=80, pattern=r"^[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*$")
]
Coord = Annotated[int, Field(ge=0, le=65535)]
Dim = Annotated[int, Field(ge=1, le=65535)]
Key = Annotated[str, Field(min_length=1, max_length=24, pattern=r"^[a-zA-Z0-9_-]+$")]
Text = Annotated[str, Field(min_length=1, max_length=2048, pattern=r"^[^\x00-\x1f\x7f]+$")]
Label = Annotated[str, Field(max_length=128, pattern=r"^[^\x00-\x1f\x7f]*$")]
Button = Literal["left", "middle", "right"]
Effect = Literal["routine", "disruptive", "unknown"]
Wait = Annotated[int, Field(ge=100, le=60000)]


MODIFIER_ORDER = ("ctrl", "alt", "altgr", "shift", "meta")
MODIFIER_ALIASES = {"control": "ctrl", "super": "meta"}
KEY_ALIASES = {"esc": "escape"}


def normalize_key(key: str) -> str:
    low = key.lower()
    return KEY_ALIASES.get(low, MODIFIER_ALIASES.get(low, low))


def shortcut(keys: list[str]) -> list[str]:
    modifiers = set(MODIFIER_ORDER)
    *prefix, key = [normalize_key(k) for k in keys]
    if key in modifiers or not set(prefix) <= modifiers or len(set(prefix)) != len(prefix):
        raise ValueError("Use distinct modifiers followed by one non-modifier key.")
    ordered = [m for m in MODIFIER_ORDER if m in prefix]
    return [*ordered, key]


def normalize_shortcut(spec: str) -> str:
    parts = [p.strip() for p in spec.split("+") if p.strip()]
    if len(parts) < 2:
        return spec.strip().lower()
    return "+".join(shortcut(parts))


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Crop(Strict):
    x: Coord
    y: Coord
    width: Dim
    height: Dim


class NoParams(Strict):
    pass


class LDAP(Strict):
    service: Literal["ldap", "slapd", "dirsrv"]


class Profile(Strict):
    vm_id: Id
    session_id: Id
    action_id: Id
    profile: Literal["editor", "system", "ldap_status", "pki_status"]
    parameters: LDAP | NoParams = Field(default_factory=NoParams)

    @model_validator(mode="after")
    def consistent(self):
        if (self.profile == "ldap_status") != isinstance(self.parameters, LDAP):
            raise ValueError("Only ldap_status takes a service")
        return self


TOOLS: dict[str, tuple[type[Strict], str, str]] = {}


def tool(name, desc, fields, access="read"):
    schema = (
        fields
        if isinstance(fields, type)
        else create_model(
            name,
            __base__=Strict,
            **{k: v if isinstance(v, tuple) else (v, ...) for k, v in fields.items()},
        )
    )
    TOOLS[name] = (schema, desc, access)


target = {"vm_id": Id}
session = dict(**target, session_id=Id)
change = dict(**session, action_id=Id)
obs = dict(**session, display_id=Id)
vision = dict(
    **obs,
    crop=(Crop | None, None),
    scale=(Annotated[float, Field(ge=0.05, le=1)], 1.0),
    image=(bool, True),
    ocr=(bool, False),
)
act = dict(**change, display_id=Id, frame_id=Id, effect=(Effect, "routine"))
point = dict(**act, coordinate_space=Literal["returned_image_pixels"], x=Coord, y=Coord)
tool("server_health", "Check transport, coordinator and effective operating mode.", {})
tool("vm_list", "List only enrolled VMs granted to this client.", {})
tool("vm_status", "Refresh power, readiness, displays and isolation blockers.", target)
tool("vm_capabilities", "Refresh capabilities, permissions, scope and evidence by VM.", target)
tool(
    "session_open",
    "Open a bounded observer or exclusive control lease for one VM.",
    dict(**target, mode=Literal["observe", "control"], action_id=Id),
    "control",
)
for suffix, desc in [
    ("renew", "Renew within the operator's time limit."),
    ("close", "Release this session."),
    ("pause", "Pause this VM until local operator resume."),
]:
    tool("session_" + suffix, desc, change, "control")
tool(
    "screen_capture",
    "Observe a guest display. Crop uses native pixels. Scale is a ratio up to 1.",
    vision,
)
tool(
    "screen_wait",
    "Wait for a significant regional change since frame_id. Timeout in milliseconds.",
    dict(**vision, frame_id=Id, timeout_ms=(Wait, 5000)),
)
tool("ui_inspect", "Read roles, names if permitted, native bounds and fresh element IDs.", obs)
tool(
    "ui_wait",
    "Wait for one accessible match. Exact name, timeout in milliseconds.",
    dict(**obs, role=Id, name=Label, timeout_ms=(Wait, 5000)),
)
tool("pointer_move", "Hover over an observed point.", point, "control")
tool(
    "pointer_click",
    "Click once or twice in a fresh returned image.",
    dict(**point, button=(Button, "left"), count=(Annotated[int, Field(ge=1, le=2)], 1)),
    "control",
)
tool(
    "pointer_scroll",
    "Scroll signed vertical notches at a point. Positive means up.",
    dict(**point, delta=Annotated[int, Field(ge=-10, le=-1)] | Annotated[int, Field(ge=1, le=10)]),
    "control",
)
tool(
    "pointer_drag",
    "Drag to another image point and release within 3 seconds.",
    dict(
        **point,
        button=(Button, "left"),
        to_x=Coord,
        to_y=Coord,
        duration_ms=(Annotated[int, Field(ge=50, le=3000)], 500),
    ),
    "control",
)
tool(
    "keyboard_type",
    "Insert Unicode into a verified focused editor. No control characters.",
    dict(**act, text=Text),
    "control",
)
tool(
    "keyboard_press",
    "Press a physical key, optionally repeated with millisecond interval.",
    dict(
        **act,
        key=Key,
        repeat=(Annotated[int, Field(ge=1, le=12)], 1),
        interval_ms=(Annotated[int, Field(ge=10, le=200)], 50),
    ),
    "control",
)
tool(
    "keyboard_chord",
    "Press ordered modifiers and one key, then release in reverse.",
    dict(**act, keys=Annotated[list[Key], Field(min_length=2, max_length=5), AfterValidator(shortcut)]),
    "control",
)
tool(
    "ui_invoke", "Invoke one fresh, unambiguous approved control.", dict(**act, element_id=Id), "control"
)
tool(
    "ui_set_value",
    "Set an observed editable field, excluding protected values.",
    dict(**act, element_id=Id, value=Text),
    "control",
)
tool(
    "vm_power",
    "Request an approved lifecycle job. Forced actions are always explicit.",
    dict(
        **change,
        action=Literal["start", "shutdown", "restart", "suspend", "resume", "force_off", "force_reset"],
    ),
    "approval",
)
tool("snapshot_list", "List snapshots on this VM.", target)
for op in ("create", "restore", "delete"):
    tool(
        "snapshot_" + op,
        f"Request approved snapshot {op} by unique name.",
        dict(**change, name=FileId),
        "approval",
    )
tool("device_list", "Inspect virtual devices and ownership.", target)
for name in ("device_connect", "device_disconnect", "iso_eject", "iso_mount"):
    tool(
        name,
        "Request approved virtual NIC or virtual media change. No physical passthrough.",
        dict(**change, device_id=Id, **({"iso_id": Id} if name == "iso_mount" else {})),
        "approval",
    )
tool("guest_health", "Check the authenticated guest helper independently of power and tools.", target)
tool(
    "guest_run_profile",
    "Run an enabled guest profile. Only ldap_status takes parameters, e.g. service=slapd.",
    Profile,
    "control",
)
for op in ("upload", "download"):
    tool(
        "guest_file_" + op,
        "Transfer a single approved staging name. No paths or links. Overwrites need approval.",
        dict(**change, file_id=FileId, overwrite=(bool, False)),
        "control",
    )
tool(
    "job_status",
    "Check a submitted job's progress, final result and recovery advice.",
    dict(**target, job_id=Id),
)
tool(
    "job_cancel",
    "Stop pending work. Already submitted actions may finish.",
    dict(**change, job_id=Id),
    "control",
)
tool(
    "audit_summary",
    "Recent redacted decisions for this VM and client.",
    dict(**target, limit=(Annotated[int, Field(ge=1, le=100)], 10)),
)

GUI = {k for k in TOOLS if k.startswith(("pointer_", "keyboard_"))} | {"ui_set_value", "ui_invoke"}
LIFECYCLE = {k for k, (_, _, access) in TOOLS.items() if access == "approval"}
