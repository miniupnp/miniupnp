# common targets for linux Makefile's

miniupnpd:	$(BASEOBJS) $(LNXOBJS) $(NETFILTEROBJS)

testupnpdescgen:	testupnpdescgen.o upnpdescgen.o

testgetifstats:	testgetifstats.o getifstats.o

testupnppermissions:	testupnppermissions.o upnppermissions.o

testgetifaddr:	testgetifaddr.o getifaddr.o getconnstatus.o

testgetroute:	testgetroute.o getroute.o upnputils.o

testssdppktgen:	testssdppktgen.o

testasyncsendto:	testasyncsendto.o asyncsendto.o upnputils.o \
	getroute.o

testminissdp:	testminissdp.o minissdp.o upnputils.o upnpglobalvars.o \
	asyncsendto.o getroute.o minirandom.o

testifacewatcher:	testifacewatcher.o ifacewatcher.o

testupnphttp:	testupnphttp.o upnphttp.o upnputils.o getroute.o \
	getosversion.o

testminirandom:	testminirandom.o minirandom.o

miniupnpdctl:	miniupnpdctl.o

clean:
	$(RM) $(ALLOBJS)
	$(RM) -r $(DEPDIR)
	$(RM) $(EXECUTABLES)
	$(RM) validateupnppermissions validategetifaddr validatessdppktgen
	$(RM) validateversion validateupnphttp validategetifstats
	$(RM) validateminirandom
	$(RM) -r dox/

dox:	$(SRCDIR)/miniupnpd.doxyconf
	(cat $< ; echo "INPUT=$(SRCDIR)" ) | $(DOXYGEN) -

# useful for debug :  make print-CPPFLAGS
print-%:
	@echo "$* = $($*)"


