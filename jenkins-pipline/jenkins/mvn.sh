#!/bin/bash
echo "*************************"
echo "********Build jar********"
echo "*************************"

docker run --rm -v /workspaces/kbi/jenkins-pipline/java-app:/app -v /root/.m2/:/root/.m2/ -w /app maven "$@"