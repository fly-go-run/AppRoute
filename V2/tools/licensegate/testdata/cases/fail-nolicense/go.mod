module example.com/fail-nolicense

go 1.26.5

require example.com/nolicensedep v0.0.0

replace example.com/nolicensedep => ../../deps/nolicense
