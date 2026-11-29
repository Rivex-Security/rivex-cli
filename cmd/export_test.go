package cmd

import "net/http"

// HardenTimeout exposes hardenTimeout to the external test package (Feature #228).
var HardenTimeout = hardenTimeout

// Feature #231 hooks: the update's source, client, allowed asset hosts and target binary.
var (
	UpdateAssetName         = updateAssetName
	UpdateDefaultBaseURL    = updateBaseURL
	UpdateDefaultAssetHosts = append([]string(nil), updateAssetHosts...)
	ReplaceViaOld           = replaceViaOld
	RemoveOldExecutable     = removeOldExecutable
)

// SetUpdateHooks points `rivex update` at a test server and a fake installed binary; the
// returned func restores the shipped values.
func SetUpdateHooks(base string, client *http.Client, assetHosts []string, exe string) func() {
	b, c, h, e := updateBaseURL, updateClient, updateAssetHosts, updateExecutable
	updateBaseURL, updateClient, updateAssetHosts = base, client, assetHosts
	updateExecutable = func() (string, error) { return exe, nil }
	return func() { updateBaseURL, updateClient, updateAssetHosts, updateExecutable = b, c, h, e }
}

// SetUpdateMaxBytes lowers the download cap; the returned func restores it.
func SetUpdateMaxBytes(n int64) func() {
	old := updateMaxBytes
	updateMaxBytes = n
	return func() { updateMaxBytes = old }
}
