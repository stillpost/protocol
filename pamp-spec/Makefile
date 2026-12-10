# pamp-spec build

DRAFTS := $(wildcard drafts/*.md)
XMLS   := $(DRAFTS:.md=.xml)
TXTS   := $(DRAFTS:.md=.txt)

.PHONY: all drafts validate vectors clean

all: drafts

drafts: $(TXTS)

drafts/%.xml: drafts/%.md
	kramdown-rfc $< > $@

drafts/%.txt: drafts/%.xml
	xml2rfc --text --out $@ $<

# The CDDL modules refer to each other, so they are checked as one document.
validate: drafts
	@tmp=$$(mktemp -t pamp-cddl); cat cddl/*.cddl > $$tmp; \
	  echo "checking all CDDL modules together"; \
	  cddl compile-cddl --cddl $$tmp; rm -f $$tmp
	@for f in $(TXTS); do echo "idnits $$f"; idnits $$f || true; done

vectors:
	ruby testvectors/generate-key-schedule.rb > testvectors/key-schedule.txt

clean:
	rm -f drafts/*.xml drafts/*.txt
