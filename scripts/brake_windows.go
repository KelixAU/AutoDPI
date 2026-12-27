package scripts

import _ "embed"

// BrakeName is the emergency brake's file name.
const BrakeName = "restore-network.ps1"

// Brake is the emergency brake script.
//
//go:embed restore-network.ps1
var Brake []byte
