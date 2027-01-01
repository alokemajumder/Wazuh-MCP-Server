FROM gcr.io/oss-fuzz-base/base-builder-python
COPY . $SRC/wazuh-mcp-server
WORKDIR $SRC/wazuh-mcp-server
COPY .clusterfuzzlite/build.sh $SRC/build.sh
