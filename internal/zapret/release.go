package zapret

import "slices"

// releaseWith is zapret2 v1.0.7: the engine's [binaries] of this platform, then the
// scripts and the decoy every platform takes, hashed from the same archive.
func releaseWith(binaries []File) Source {
	return Source{
		Version: "1.0.7",
		URL:     "https://github.com/bol-van/zapret2/releases/download/v1.0.7/zapret2-v1.0.7.zip",
		MaxSize: 16 << 20,
		Files: slices.Concat(binaries, []File{
			{"zapret2-v1.0.7/lua/zapret-lib.lua", "lua/zapret-lib.lua",
				"6bf528fef1f0fc3c65e189216fc8a06bb873f6e25d1c29d2bfa4695a09b73440"},
			{"zapret2-v1.0.7/lua/zapret-antidpi.lua", "lua/zapret-antidpi.lua",
				"6d1fa9168e5de1682fef91fd174f68b58c50f6739ef00f42ca7db2b940b6246d"},
			{"zapret2-v1.0.7/lua/zapret-auto.lua", "lua/zapret-auto.lua",
				"23a9b99a776d868d92f4cc0ee5110f5c1f12fe746620d9c0337022dbc2f52df0"},
			{"zapret2-v1.0.7/files/fake/quic_initial_www_google_com.bin", "files/quic_initial_www_google_com.bin",
				"f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a"},
		}),
	}
}
