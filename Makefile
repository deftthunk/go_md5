.PHONY: build test windows

export GOAMD64 := v3
export GOEXPERIMENT := simd
export CGO_ENABLED := 0

build:
	go build -mod=vendor -o go_md5 .

test:
	go test -mod=vendor ./...

windows:
	GOOS=windows GOARCH=amd64 go build -mod=vendor -o go_md5.exe .
