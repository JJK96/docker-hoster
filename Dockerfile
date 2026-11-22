FROM python:3.15.1-alpine

RUN pip install docker pyyaml cryptography
RUN mkdir /hoster
WORKDIR /hoster
ADD hoster.py /hoster/

CMD ["python", "-u", "hoster.py"]
