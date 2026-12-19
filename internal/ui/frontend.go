package ui

// Frontend is the only type bound into the webview: one method, so the
// bridge's other methods (channels, Run) stay private to Go.
type Frontend struct{ B *Bridge }

// Call is what the frontend's transport invokes (see frontend/src/api).
func (f *Frontend) Call(method, params string) string { return f.B.Call(method, params) }
