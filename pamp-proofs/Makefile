.PHONY: all tamarin proverif cryptoverif check

all: check

check:
	@echo "Layout check:"
	@for f in tamarin/*.spthy; do test -s "$$f" && echo "  ok  $$f"; done
	@echo "Property IDs referenced:"
	@grep -rhoE "(CONF|FS|PCS|AUTH|DENY|META|ID|DEV|SYNC|PAIR|ROOM|REPL|AVAIL|CENS|IMPL)-[0-9]+" tamarin proverif cryptoverif | sort -u

tamarin:
	@command -v tamarin-prover >/dev/null 2>&1 || { echo "tamarin-prover not installed"; exit 1; }
	@for f in tamarin/*.spthy; do \
	  case $$f in tamarin/rooms-deny.spthy) flags=--auto-sources;; *) flags=;; esac; \
	  tamarin-prover $$flags --prove $$f +RTS -M4G -RTS; done

proverif:
	@command -v proverif >/dev/null 2>&1 || { echo "proverif not installed"; exit 1; }
	@for f in proverif/*.pv; do proverif $$f; done

cryptoverif:
	@scripts/run-cryptoverif.sh