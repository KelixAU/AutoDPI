//go:build !windows

package scripts

import _ "embed"

// BrakeName is the emergency brake's file name.
const BrakeName = "restore-network.sh"

// Brake is the emergency brake script.
//
//go:embed restore-network.sh
var Brake []byte
