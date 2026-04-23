from ifc_api import sink, source


def publish(value):
    sink(value, to="Public", name="stdout")


password = source("Secret", name="password")
publish(password)
