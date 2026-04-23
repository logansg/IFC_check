from ifc_api import declassify, sink, source

password = source("Secret", name="password")
ok = declassify(password, to="Public", reason="password_check")
sink(ok, to="Public", name="stdout")
