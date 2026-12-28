package zapret

import "testing"

func TestOnlyAWinDivertOfOursIsRemoved(t *testing.T) {
	ours := `C:\ProgramData\Verqis Service\Data\zapret2`
	for image, want := range map[string]bool{
		`\??\C:\ProgramData\Verqis Service\Data\zapret2\1.0.5.2\WinDivert64.sys`: true,
		`\??\c:\programdata\verqis service\data\ZAPRET2\1.0.5.2\WinDivert64.sys`: true,
		`"C:\ProgramData\Verqis Service\Data\zapret2\1.0.5.2\WinDivert64.sys"`:   true,
		`\??\C:\Program Files\GoodbyeDPI\x86_64\WinDivert64.sys`:                 false,
		`\??\C:\ProgramData\Verqis Service\Data\zapret2-other\WinDivert64.sys`:   false,
		`\??\C:\ProgramData\Verqis Service\Data\zapret2\..\WinDivert64.sys`:      false,
		ours: false,
	} {
		if got := within(image, ours); got != want {
			t.Errorf("%s: ours %v, want %v", image, got, want)
		}
	}
}
