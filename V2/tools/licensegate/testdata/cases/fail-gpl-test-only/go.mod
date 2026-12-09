module example.com/fail-gpl-test-only

go 1.26.5

require example.com/gpldep v0.0.0

replace example.com/gpldep => ../../deps/gpl
