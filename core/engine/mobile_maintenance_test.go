package engine

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type countedTrafficSource struct {
	*fakeTrackers
	scans atomic.Int64
}

func (s *countedTrafficSource) Connections() ([]ConnInfo, ConnTotals) {
	s.scans.Add(1)
	return s.fakeTrackers.Connections()
}

func TestMobileTrafficMaintenance(t *testing.T) {
	old, sample, flush := mobileMaintenance, trafficSampleEvery, trafficFlushEvery
	defer func() { mobileMaintenance, trafficSampleEvery, trafficFlushEvery = old, sample, flush }()
	trafficSampleEvery, trafficFlushEvery = time.Minute, 5*time.Minute
	for _, mobile := range []bool{false, true} {
		mobileMaintenance = mobile
		synctest.Test(t, func(t *testing.T) {
			c := newTrafficCounter(time.Now)
			src := &countedTrafficSource{fakeTrackers: newFakeTrackers()}
			c.src = src
			c.start(t.TempDir())
			defer c.stop()
			synctest.Wait()
			before := src.scans.Load()
			row := src.open("DIRECT")
			for range 10 {
				src.up(row, 100)
				time.Sleep(time.Minute)
				synctest.Wait()
				up, _ := minuteSum(c.latestMinute())
				if up != 100 {
					t.Fatalf("minute total %d", up)
				}
			}
			delta := src.scans.Load() - before
			t.Logf("mobile=%t scans in ten minutes=%d", mobile, delta)
			want := int64(20)
			if mobile {
				want = 10
			}
			if delta != want {
				t.Fatalf("scans=%d want %d", delta, want)
			}
			if c.today().Direct != 1000 {
				t.Fatal("incorrect daily traffic")
			}
			if _, err := os.Stat(c.path); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMobileWatchParksAndResumes(t *testing.T) {
	old := backgroundChecksEnabled()
	defer checksEnabled.Store(old)
	synctest.Test(t, func(t *testing.T) {
		checksEnabled.Store(true)
		wake := make(chan struct{}, 1)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var ticks atomic.Int64
		go watchDeadGroups(ctx, 30*time.Second, wake, func(time.Time) { ticks.Add(1) })
		synctest.Wait()
		time.Sleep(61 * time.Second)
		if ticks.Load() != 2 {
			t.Fatal("online polling failed")
		}
		checksEnabled.Store(false)
		wake <- struct{}{}
		synctest.Wait()
		time.Sleep(time.Hour)
		if ticks.Load() != 2 {
			t.Fatal("polling continued while asleep")
		}
		checksEnabled.Store(true)
		wake <- struct{}{}
		synctest.Wait()
		time.Sleep(31 * time.Second)
		if ticks.Load() != 3 {
			t.Fatal("watch did not restart")
		}
	})
}

func TestMobileCoreMaintenance(t *testing.T) {
	old := mobileMaintenance
	mobileMaintenance = true
	t.Cleanup(func() { mobileMaintenance = old })
	startEnhancedCore(t, "", "MATCH,DIRECT")
	if activeDiagnostics.Load() != nil || fakeState.stop != nil {
		t.Fatal("unexpected periodic worker")
	}
	ip := fakeIPOf(t, "mobile-persist.example")
	pool := liveNames().pool
	if !pool.NeedsSync() {
		t.Fatal("missing dirty assignment")
	}
	saveChangedFakePool()
	if pool.NeedsSync() {
		t.Fatal("assignment not saved")
	}
	if again := fakeIPOf(t, "mobile-persist.example"); again != ip || pool.NeedsSync() {
		t.Fatal("hit dirtied the pool")
	}
	if report := RelieveMobileMemoryPressure(); !strings.Contains(report, "fakeMappings=1 ") {
		t.Fatal(report)
	}
	echo, _ := echoServer(t)
	expectEcho(t, dial(t, "127.0.0.1", echo, Identity{}))
	NetworkEvent(NetAsleep, ChangeSame)
	NetworkEvent(NetOnline, ChangeSame)
}
