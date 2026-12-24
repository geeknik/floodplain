"""Read domain registration data from RDAP, the successor of WHOIS.

No network access: ``sfp_whois`` fetches, this module parses. Responses are
external input, partly controlled by whoever registered the domain, so
unexpected shapes are skipped and everything kept is bounded.
"""

import json
import re
import typing
import urllib.parse

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+(?:[a-z]{{2,63}}|xn--[a-z0-9-]{{1,59}})")
# Names that resolve inside a private network rather than on the internet.
_PRIVATE_SUFFIXES = (".arpa", ".corp", ".home", ".internal", ".intranet", ".lan", ".local", ".localdomain", ".localhost", ".onion")

# Registries that run an RDAP service without listing it at IANA (checked 2026-12-23).
_UNLISTED = dict.fromkeys(("ac", "io", "me", "sh"), "https://rdap.identitydigital.services/rdap/")

_MAX_VALUE_LENGTH = 256
_MAX_VALUES = 20
_MAX_ENTITIES = 50

_EVENTS = {"registration": "Creation Date", "last changed": "Updated Date", "expiration": "Registry Expiry Date"}
_CONTACTS = {"registrant": "Registrant", "administrative": "Admin", "technical": "Tech", "billing": "Billing"}
# Positions in the structured jCard address (RFC 7095).
_ADDRESS = ((2, "Street"), (3, "City"), (4, "State/Province"), (5, "Postal Code"), (6, "Country"))


class RdapRecord(typing.NamedTuple):
    """A domain's registration data."""

    fields: typing.Dict[str, typing.List[str]]  # WHOIS label to values
    registrar: typing.Optional[str]
    registrarUrl: typing.Optional[str]          # the registrar's own, often fuller, record


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _dicts(value) -> list:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _load(content: str) -> dict:
    try:
        return _dict(json.loads(content))
    except (TypeError, ValueError, RecursionError):
        return {}


def _add(fields: dict, label: str, value) -> None:
    """Add a value unless it is empty, redacted, repeated or one too many.

    Args:
        fields (dict): record fields to extend
        label (str): WHOIS label
        value: value; anything but text is skipped
    """
    if not isinstance(value, str):
        return
    # One value is one line: contact details must not forge other fields.
    value = " ".join(value[:_MAX_VALUE_LENGTH].split())
    if not value or "redacted" in value.lower():
        return
    values = fields.get(label, [])
    if value not in values and len(values) < _MAX_VALUES:
        fields[label] = values + [value]


def _asciiDomain(domain: str) -> typing.Optional[str]:
    try:
        name = domain.encode("idna").decode("ascii").lower()
    except (AttributeError, UnicodeError):
        return None
    return name if _DOMAIN.fullmatch(name) else None


def parseBootstrap(content: str) -> typing.Dict[str, str]:
    """Parse IANA's list of RDAP services for domains.

    Args:
        content (str): https://data.iana.org/rdap/dns.json

    Returns:
        dict: domain suffix to HTTPS service URL; empty if the content is not usable
    """
    services = _load(content).get("services")
    result = {}
    for service in services if isinstance(services, list) else []:
        if not isinstance(service, list) or len(service) != 2 or not all(isinstance(part, list) for part in service):
            continue
        suffixes, urls = service
        url = next((u for u in urls if isinstance(u, str) and u.startswith("https://")), None)
        if url:
            result.update({suffix.lower(): url for suffix in suffixes if isinstance(suffix, str)})
    return {**_UNLISTED, **result} if result else {}


def domainUrl(services: typing.Dict[str, str], domain: str) -> typing.Optional[str]:
    """Build the registry's RDAP address for a domain.

    Args:
        services (dict): result of parseBootstrap()
        domain (str): domain name

    Returns:
        str: URL, or None if the name is malformed or its registry has no RDAP service
    """
    name = _asciiDomain(domain)
    if not name:
        return None
    labels = name.split(".")
    for i in range(1, len(labels)):
        service = services.get(".".join(labels[i:]))
        if service:
            return f"{service.rstrip('/')}/domain/{name}"
    return None


def _registrarUrl(links, name: str) -> typing.Optional[str]:
    for link in _dicts(links):
        href = link.get("href")
        if link.get("rel") != "related" or link.get("type") != "application/rdap+json" or not isinstance(href, str):
            continue
        # The address comes from the response: accept only a public RDAP lookup.
        try:
            url = urllib.parse.urlsplit(href)
            host, port = (url.hostname or "").lower(), url.port
        except ValueError:
            continue
        if (
            url.scheme == "https" and port in (None, 443) and "@" not in url.netloc and not url.query
            and _DOMAIN.fullmatch(host) and not host.endswith(_PRIVATE_SUFFIXES)
            and url.path.lower().endswith(f"/domain/{name}")
        ):
            return href
    return None


def _card(entity: dict) -> typing.List[tuple]:
    """List an entity's jCard properties.

    Args:
        entity (dict): RDAP entity

    Returns:
        list: (name, parameters, value) tuples
    """
    card = entity.get("vcardArray")
    if not isinstance(card, list) or len(card) < 2 or not isinstance(card[1], list):
        return []
    return [(prop[0], _dict(prop[1]), prop[3]) for prop in card[1][:_MAX_ENTITIES]
            if isinstance(prop, list) and len(prop) >= 4 and isinstance(prop[0], str)]


def _addPhone(fields: dict, prefix: str, params: dict, value) -> None:
    if isinstance(value, str):
        _add(fields, f"{prefix} {'Fax' if 'fax' in str(params.get('type')) else 'Phone'}", re.sub(r"^tel:", "", value))


def _addAddress(fields: dict, prefix: str, params: dict, value) -> None:
    parts = value if isinstance(value, list) else []
    for position, label in _ADDRESS:
        part = parts[position] if len(parts) > position else None
        for line in part if isinstance(part, list) else [part]:
            _add(fields, f"{prefix} {label}", line)
    _add(fields, f"{prefix} Country", params.get("cc"))


def _addContact(fields: dict, prefix: str, entity: dict) -> None:
    for name, params, value in _card(entity):
        if name == "fn":
            _add(fields, f"{prefix} Name", value)
        elif name == "org":
            _add(fields, f"{prefix} Organization", value)
        elif name == "email":
            _add(fields, f"{prefix} Email", value)
        elif name == "tel":
            _addPhone(fields, prefix, params, value)
        elif name == "adr":
            _addAddress(fields, prefix, params, value)


def _addRegistrar(fields: dict, entity: dict) -> None:
    for name, _, value in _card(entity):
        if name == "fn":
            _add(fields, "Registrar", value)
        elif name == "url":
            _add(fields, "Registrar URL", value)
    for publicId in _dicts(entity.get("publicIds")):
        if publicId.get("type") == "IANA Registrar ID":
            _add(fields, "Registrar IANA ID", publicId.get("identifier"))
    for contact in _dicts(entity.get("entities"))[:_MAX_ENTITIES]:
        if "abuse" in _roles(contact):
            for name, params, value in _card(contact):
                if name == "email":
                    _add(fields, "Registrar Abuse Contact Email", value)
                elif name == "tel":
                    _addPhone(fields, "Registrar Abuse Contact", params, value)


def _roles(entity: dict) -> list:
    roles = entity.get("roles")
    return [role for role in roles if isinstance(role, str)] if isinstance(roles, list) else []


def parseDomain(content: str, domain: str) -> typing.Optional[RdapRecord]:
    """Parse an RDAP domain response.

    Args:
        content (str): response body
        domain (str): domain the response must be about

    Returns:
        RdapRecord: the record, or None if the response is not a record of this domain
    """
    data = _load(content)
    name = _asciiDomain(domain)
    if not name or str(data.get("ldhName")).lower().rstrip(".") != name:
        return None

    fields = {}
    _add(fields, "Domain Name", name)
    _add(fields, "Registry Domain ID", data.get("handle"))
    for event in _dicts(data.get("events")):
        action = event.get("eventAction")
        if isinstance(action, str) and action in _EVENTS:
            _add(fields, _EVENTS[action], event.get("eventDate"))

    entities = _dicts(data.get("entities"))[:_MAX_ENTITIES]
    for entity in entities:
        if "registrar" in _roles(entity):
            _addRegistrar(fields, entity)
    for status in data["status"] if isinstance(data.get("status"), list) else []:
        _add(fields, "Domain Status", status)
    for entity in entities:
        for role in _roles(entity):
            if role in _CONTACTS:
                _addContact(fields, _CONTACTS[role], entity)
    for server in _dicts(data.get("nameservers")):
        if isinstance(server.get("ldhName"), str):
            _add(fields, "Name Server", server["ldhName"].lower().rstrip("."))
    signed = _dict(data.get("secureDNS")).get("delegationSigned")
    if isinstance(signed, bool):
        _add(fields, "DNSSEC", "signedDelegation" if signed else "unsigned")

    return RdapRecord(fields, fields.get("Registrar", [None])[0], _registrarUrl(data.get("links"), name))


def merge(registry: RdapRecord, registrar: typing.Optional[RdapRecord]) -> RdapRecord:
    """Complete the registry's record with fields only the registrar has.

    Args:
        registry (RdapRecord): authoritative record
        registrar (RdapRecord): the registrar's record, or None

    Returns:
        RdapRecord: combined record
    """
    if not registrar:
        return registry
    return RdapRecord({**registry.fields, **{label: values for label, values in registrar.fields.items()
                                             if label not in registry.fields}},
                      registry.registrar or registrar.registrar, registry.registrarUrl)


def toText(record: RdapRecord) -> str:
    """Format a record like WHOIS output, which other modules search for contacts.

    Args:
        record (RdapRecord): record

    Returns:
        str: one "Label: value" per line
    """
    return "\n".join(f"{label}: {value}" for label, values in record.fields.items() for value in values)
