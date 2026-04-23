from ifc_api import sink, source

secret = source("Secret", name="customer_ssn")
public: "Public" = 0

if secret:
    public = 1

sink(secret, to="Public", name="stdout")
