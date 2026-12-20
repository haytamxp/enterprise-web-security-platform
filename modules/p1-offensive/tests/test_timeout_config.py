
import pytest

from timeout_config import TimeoutConfig, DEFAULT_TIMEOUTS
from dns_ip_scanner import DNSIPScanner


def test_valeurs_par_defaut():
    assert DEFAULT_TIMEOUTS.http == 5.0
    assert DEFAULT_TIMEOUTS.dns_query == 3.0
    assert DEFAULT_TIMEOUTS.dns_lifetime == 5.0


@pytest.mark.parametrize(
    "parametre",
    ["http", "dns_query", "dns_lifetime"],
)
@pytest.mark.parametrize(
    "valeur",
    [0, -1, float("inf"), float("nan"), True],
)
def test_configuration_refuse_timeout_invalide(parametre, valeur):
    valeurs = {
        "http": 5.0,
        "dns_query": 3.0,
        "dns_lifetime": 5.0,
    }

    valeurs[parametre] = valeur

    with pytest.raises(ValueError):
        TimeoutConfig(**valeurs)


def test_configuration_personnalisee():
    configuration = TimeoutConfig(
        http=2.0,
        dns_query=1.5,
        dns_lifetime=4.0,
    )

    assert configuration.http == 2.0
    assert configuration.dns_query == 1.5
    assert configuration.dns_lifetime == 4.0


def test_dns_scanner_utilise_configuration_personnalisee():
    configuration = TimeoutConfig(
        http=2.0,
        dns_query=1.5,
        dns_lifetime=4.0,
    )

    scanner = DNSIPScanner(timeouts=configuration)

    assert scanner.resolver.timeout == 1.5
    assert scanner.resolver.lifetime == 4.0


def test_dns_scanner_conserve_les_anciens_overrides():
    scanner = DNSIPScanner(
        timeout=1.0,
        lifetime=2.0,
    )

    assert scanner.resolver.timeout == 1.0
    assert scanner.resolver.lifetime == 2.0
