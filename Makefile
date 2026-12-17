.PHONY: build test windows

export GOAMD64 := v3
export GOEXPERIMENT := simd
export CGO_ENABLED := 0

build:
	go build -o go_md5 .

test:
	go test ./...

windows:
	GOOS=windows GOARCH=amd64 go build -o go_md5.exe .
