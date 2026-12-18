# P2 artifact: rebuild every MOCK number of the paper, and check nothing drifted.
#
#   make reproduce-mock     build the pinned image, rerun every MOCK benchmark inside it, regenerate results,
#                           dataset, tables and figures, then run the drift check (fails on any difference)
#   make check              drift check only (inside the image)
#   make reproduce-live     R1 with real models (keys from env; costs money; NEVER in CI; needs AGENTOS_ARTIFACT_LIVE=yes)
#   make estimate-live      print the live run's planned model calls and a cost range (no model is called)
#   make lock               recompile requirements.lock (hashes) in the pinned base image
#   make record-image       write the built image ID into IMAGE.md
#
# Run from paper/artifact/ or with `make -C paper/artifact <target>`. Needs Docker and GNU make on the host.
# The *-native targets run inside the image (the outer targets call them); they also work in any environment that
# installed requirements.lock.

ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
IMAGE ?= agentos-artifact:p2
BASE := python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
PYTHON ?= python
# run as the calling user on Linux/macOS so generated files are not owned by root
DOCKER_USER := $(shell id -u >/dev/null 2>&1 && echo "--user $$(id -u):$$(id -g)")
DOCKER_RUN := docker run --rm --network none $(DOCKER_USER) -v "$(ROOT):/work" -w /work $(IMAGE)
# provider keys forwarded by NAME only to the live run (values never appear in a command line or a file)
LIVE_KEYS := ANTHROPIC_API_KEY OPENAI_API_KEY GEMINI_API_KEY GROQ_API_KEY DEEPSEEK_API_KEY OPENROUTER_API_KEY \
             TOGETHERAI_API_KEY FIREWORKS_AI_API_KEY HUGGINGFACE_API_KEY ZAI_API_KEY OMNIROUTE_API_KEY \
             OPENAI_COMPATIBLE_API_KEY

.PHONY: image reproduce-mock check reproduce-mock-native check-native reproduce-live reproduce-live-native \
        estimate-live lock record-image

image:
	docker build -f "$(ROOT)/paper/artifact/Dockerfile" -t $(IMAGE) "$(ROOT)"

reproduce-mock: image
	$(DOCKER_RUN) make -C paper/artifact reproduce-mock-native check-native CHECK_ARGS=--git

check: image
	$(DOCKER_RUN) make -C paper/artifact check-native

reproduce-mock-native:
	cd "$(ROOT)" && $(PYTHON) paper/artifact/reproduce.py mock
	cd "$(ROOT)" && $(PYTHON) paper/artifact/export_awib.py
	cd "$(ROOT)" && $(PYTHON) paper/artifact/render.py

check-native:
	cd "$(ROOT)" && $(PYTHON) paper/artifact/check_drift.py $(CHECK_ARGS)

reproduce-live: image
	@test "$(AGENTOS_ARTIFACT_LIVE)" = "yes" || { echo "reproduce-live calls paid models: set AGENTOS_ARTIFACT_LIVE=yes (see README: cost)"; exit 2; }
	docker run --rm $(DOCKER_USER) -v "$(ROOT):/work" -w /work -e AGENTOS_ARTIFACT_LIVE \
	    $(foreach k,$(LIVE_KEYS),-e $(k)) $(IMAGE) make -C paper/artifact reproduce-live-native

reproduce-live-native:
	@test "$(AGENTOS_ARTIFACT_LIVE)" = "yes" || { echo "set AGENTOS_ARTIFACT_LIVE=yes"; exit 2; }
	cd "$(ROOT)" && $(PYTHON) paper/artifact/reproduce.py live

estimate-live: image
	$(DOCKER_RUN) python paper/artifact/estimate_live_cost.py

lock:
	docker run --rm -v "$(ROOT):/src" -w /src $(BASE) sh -c "pip install --quiet pip-tools==7.5.2 && \
	    pip-compile --quiet --generate-hashes --allow-unsafe --strip-extras --no-emit-index-url \
	    --output-file paper/artifact/requirements.lock paper/artifact/requirements.in"

record-image: image
	cd "$(ROOT)" && $(PYTHON) paper/artifact/record_image.py $(IMAGE)
