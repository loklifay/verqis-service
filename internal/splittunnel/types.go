package splittunnel

// Mode is which half of the list uses the tunnel.
type Mode string

const (
	ModeOff Mode = "off"

	// ModeExclude sends the chosen applications past the tunnel.
	ModeExclude Mode = "exclude"

	// ModeInclude sends only the chosen applications through the tunnel by
	// inverting the address pair.
	ModeInclude Mode = "include"
)

func ParseMode(value string) Mode {
	switch Mode(value) {
	case ModeExclude:
		return ModeExclude
	case ModeInclude:
		return ModeInclude
	default:
		return ModeOff
	}
}

type Plan struct {
	Mode Mode

	// Paths as the screen collected them. Never logged: a path names the user.
	Paths []string

	TunnelLUID uint64
}

func (p Plan) wanted() bool { return p.Mode != ModeOff && len(p.Paths) > 0 }

// Membership is what a list in force says of one program.
type Membership struct {
	// Entry of the list that names the program, as the client spelled it, empty where none does.
	Entry string

	// InForce is false while nothing holds the list, which leaves [Entry] unknown.
	InForce bool
}

type Status struct {
	Installed bool `json:"installed"`
	Active    bool `json:"active"`

	// Partial: chosen programs that start now may stay out of the policy (Linux watcher down).
	Partial bool   `json:"partial,omitempty"`
	Reason  Reason `json:"reason,omitempty"`

	Folders []Folder `json:"folders,omitempty"`

	// Returnable: the original client's service is down since the driver was taken from it.
	Returnable bool `json:"returnable,omitempty"`
}

// Reason says why split tunneling is unavailable.
type Reason string

const (
	ReasonNone Reason = ""

	// The Mullvad client owns the driver.
	ReasonMullvad Reason = "mullvad"

	// The original AmneziaVPN client holds it.
	ReasonOriginal Reason = "original"

	// The original's kernel service has the driver loaded with its daemon gone, so its last list may remain.
	ReasonOriginalDriver Reason = "original_driver"

	// The driver is loaded and neither we nor anyone we can name put it there.
	ReasonForeign Reason = "foreign"

	// The driver's device is deleted while a held handle pins the image. Only a reboot ends it.
	ReasonUnloading Reason = "unloading"

	// The SCM would not open.
	ReasonNoAccess Reason = "no_access"

	// The caller asked for a kernel driver without being elevated.
	ReasonNotElevated Reason = "not_elevated"
)

type Program struct {
	// Full path in the form a person reads and the policy is written in.
	Path string

	Name string

	// System marks programs under the Windows directory, which the picker hides by default.
	System bool
}
