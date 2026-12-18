FROM public.ecr.aws/lambda/microvms:al2023-minimal
RUN dnf install -y python3.12 bash util-linux && dnf clean all
WORKDIR /opt/demo
COPY box-core/ /opt/box/
COPY app.py practice.py box-package.json ./
RUN chmod 755 /opt/box/* && mkdir -m 700 /work
EXPOSE 8080 9000
CMD ["/usr/bin/python3.12", "/opt/demo/app.py"]
