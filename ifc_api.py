def source(label: str, name: str | None = None):
    raise RuntimeError("ifc_api.source is a static-analysis marker and should not be executed")


def sink(value, to: str, name: str | None = None):
    raise RuntimeError("ifc_api.sink is a static-analysis marker and should not be executed")


def declassify(value, to: str, reason: str):
    raise RuntimeError("ifc_api.declassify is a static-analysis marker and should not be executed")
