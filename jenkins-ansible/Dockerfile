# Use the official Jenkins image as the base
FROM jenkins/jenkins

# Switch to root user to install packages
USER root
RUN curl -O https://bootstrap.pypa.io/pip/2.7/get-pip.py && \
    python get-pip.py && \
    pip install ansible --upgrade


# Switch back to the Jenkins user
USER jenkins