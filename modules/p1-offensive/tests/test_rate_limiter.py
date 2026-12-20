
import threading
import time

import pytest

from rate_limiter import RateLimiter, RateLimitExceeded


def test_configuration_par_defaut():
    limiter = RateLimiter()

    assert limiter.requetes_par_seconde == 2
    assert limiter.requetes_par_minute == 60
    assert limiter.concurrence_max == 2
    assert limiter.attente_max == 5.0


@pytest.mark.parametrize(
    "parametres",
    [
        {"requetes_par_seconde": 0},
        {"requetes_par_minute": 0},
        {"concurrence_max": 0},
        {"attente_max": 0},
        {"attente_max": float("inf")},
        {"requetes_par_seconde": True},
        {"concurrence_max": True},
    ],
)
def test_configuration_invalide_refusee(parametres):
    with pytest.raises(ValueError):
        RateLimiter(**parametres)


def test_limite_de_debit_respectee():
    limiter = RateLimiter(
        requetes_par_seconde=1,
        requetes_par_minute=60,
        concurrence_max=1,
        attente_max=2,
    )

    debut = time.monotonic()

    with limiter.operation():
        pass

    with limiter.operation():
        pass

    duree = time.monotonic() - debut

    assert duree >= 0.9


def test_limite_de_concurrence():
    limiter = RateLimiter(
        requetes_par_seconde=10,
        requetes_par_minute=60,
        concurrence_max=2,
        attente_max=2,
    )

    actifs = 0
    maximum_observe = 0
    lock = threading.Lock()

    def operation():
        nonlocal actifs, maximum_observe

        with limiter.operation():
            with lock:
                actifs += 1
                maximum_observe = max(maximum_observe, actifs)

            time.sleep(0.15)

            with lock:
                actifs -= 1

    threads = [
        threading.Thread(target=operation)
        for _ in range(6)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join()

    assert maximum_observe == 2


def test_semaphore_libere_apres_exception():
    limiter = RateLimiter(
        requetes_par_seconde=10,
        requetes_par_minute=60,
        concurrence_max=1,
    )

    with pytest.raises(RuntimeError):
        with limiter.operation():
            raise RuntimeError("Erreur simulée")

    with limiter.operation():
        pass


def test_refus_si_attente_concurrence_depasse_delai():
    limiter = RateLimiter(
        requetes_par_seconde=10,
        requetes_par_minute=60,
        concurrence_max=1,
        attente_max=0.1,
    )

    evenement = threading.Event()

    def operation_bloquante():
        with limiter.operation():
            evenement.set()
            time.sleep(0.4)

    thread = threading.Thread(target=operation_bloquante)
    thread.start()

    assert evenement.wait(timeout=1)

    with pytest.raises(RateLimitExceeded):
        with limiter.operation():
            pass

    thread.join()
