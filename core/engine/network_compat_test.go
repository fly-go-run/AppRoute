package engine

// NetworkChanged is the pre-N3 pair of events as the older tests use it: offline = the connectivity is gone, online = a
// major change (everything closed, quiet window and probe).
func NetworkChanged(offline bool) {
	if offline {
		NetworkEvent(NetOffline, ChangeSame)
		return
	}
	NetworkEvent(NetOnline, ChangeMajor)
}
