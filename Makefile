# The one-command demo from a clone (spec 008 AC-1); needs Go.
.PHONY: demo
demo:
	mkdir -p bin
	go build -o bin/bulwark ./cmd/bulwark
	go build -o bin/bulwark-lab ./lab/cmd/bulwark-lab
	BULWARK_LAB=1 bin/bulwark-lab demo --bulwark bin/bulwark --root .
