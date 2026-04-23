from ifc_api import sink, source

flag = source("Secret", name="flag")
low: "Public" = 0

if flag:
    low = 1

sink(low, to="Public", name="stdout")
