#!/bin/bash
echo "*************************"
echo "********Build jar********"
echo "*************************"

docker run --rm -v $PWD/javaapp:/app -v /root/.m2/:/root/.m2/ -w /app maven "$@"