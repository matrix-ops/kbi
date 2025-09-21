FROM jenkins/jenkins:lts-centos
USER root

ARG DOCKER_CLIENT=docker-17.06.2-ce.tgz
# ARG Docker_client = Docker-17.06.2-T.tgz


#install docker
# RUN yum install -y sudo yum-utils device-mapper-persistent-data lvm2
RUN cd /tmp/ && \
    curl -sSL -O https://download.docker.com/linux/static/stable/x86_64/${DOCKER_CLIENT} \
    && tar zxf ${DOCKER_CLIENT} \
    && mkdir -p /usr/local/bin \
    && mv ./docker/docker /usr/local/bin \
    && chmod +x /usr/local/bin/docker \
    && rm -rf /tmp/* 
RUN groupadd docker
RUN usermod -aG docker jenkins

USER jenkins