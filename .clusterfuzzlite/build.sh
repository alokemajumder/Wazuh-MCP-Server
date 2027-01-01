#!/bin/bash -eu
# Builds every harness in tests/fuzz into $OUT for ClusterFuzzLite.

# The base image's Python can be older than the package's declared minimum; the modules
# under test do not need the newer one.
pip3 install --ignore-requires-python .

for fuzzer in tests/fuzz/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer"
done
