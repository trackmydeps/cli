module x

go 1.22
toolchain go1.22.3

require example.com/a v1.0.0
require "example.com/b" v1.2.0 // indirect

require (
	example.com/c v0.0.0-20230101000000-abcdefabcdef
	example.com/d v2.0.0+incompatible // indirect
)

replace example.com/a => ../a
replace example.com/c v0.0.0-20230101000000-abcdefabcdef => example.com/c2 v0.1.0

exclude example.com/e v1.0.0
