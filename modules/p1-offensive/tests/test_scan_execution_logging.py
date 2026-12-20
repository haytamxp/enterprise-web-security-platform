
from unittest.mock import MagicMock, patch

from circuit_breaker import Etat
from scan_runner import lancer_scan, SCAN_EXECUTIONS_LOG
from network_client import OperationReseauRefusee


URL_AUTORISEE = "https://orchidisland.immo/private?token=secret"


def preparer_composants():
    whitelist = [MagicMock()]

    decision = MagicMock()
    decision.authorized = True
    decision.reason = "Cible autorisée"

    breaker = MagicMock()
    breaker.etat.return_value = Etat.NORMAL

    client = MagicMock()
    resume = MagicMock()

    return whitelist, decision, breaker, client, resume


def preparer_scan():
    whitelist, decision, breaker, client, resume = preparer_composants()

    patches = [
        patch("scan_runner.charger_whitelist", return_value=whitelist),
        patch("scan_runner.TargetGate"),
        patch("scan_runner.charger_baseline", return_value=MagicMock()),
        patch(
            "scan_runner.CircuitBreaker.depuis_baseline",
            return_value=breaker,
        ),
        patch("scan_runner.NetworkClient", return_value=client),
        patch("scan_runner.executer_scan", return_value=resume),
    ]

    mocks = [p.start() for p in patches]
    mocks[1].return_value.validate.return_value = decision

    return patches, mocks, decision, resume


def arreter_patches(patches):
    for p in reversed(patches):
        p.stop()


def test_journalisation_execution_reussie():
    patches, _, _, resume = preparer_scan()

    try:
        with patch("scan_runner.enregistrer_evenement") as logger:
            resultat = lancer_scan(URL_AUTORISEE, True)

        assert resultat.success is True
        assert resultat.resume is resume

        evenements = [
            appel.kwargs["event"]
            for appel in logger.call_args_list
        ]

        assert evenements == [
            "scan_execution_started",
            "scan_execution_completed",
        ]

        debut = logger.call_args_list[0].kwargs["details"]
        fin = logger.call_args_list[1].kwargs["details"]

        assert debut["execution_id"] == fin["execution_id"]
        assert debut["host"] == "orchidisland.immo"
        assert fin["success"] is True
        assert fin["duration_ms"] >= 0

        assert "private" not in str(debut)
        assert "token" not in str(debut)
        assert "secret" not in str(debut)

        assert all(
            appel.kwargs["fichier"] == SCAN_EXECUTIONS_LOG
            for appel in logger.call_args_list
        )

    finally:
        arreter_patches(patches)


def test_refus_target_gate_journalise():
    patches, _, decision, _ = preparer_scan()
    decision.authorized = False
    decision.reason = "Domaine absent de la whitelist"

    try:
        with patch("scan_runner.enregistrer_evenement") as logger:
            resultat = lancer_scan(URL_AUTORISEE, True)

        assert resultat.success is False

        evenements = [
            appel.kwargs["event"]
            for appel in logger.call_args_list
        ]

        assert evenements == [
            "scan_execution_started",
            "scan_execution_refused",
        ]

        details = logger.call_args_list[-1].kwargs["details"]
        assert details["reason"] == "target_gate_denied"

    finally:
        arreter_patches(patches)


def test_echec_journalisation_initiale_interrompt_scan():
    with patch(
        "scan_runner.enregistrer_evenement",
        side_effect=OSError("Disque indisponible"),
    ), patch("scan_runner.charger_whitelist") as whitelist:

        resultat = lancer_scan(URL_AUTORISEE, True)

    assert resultat.success is False
    assert "journaliser" in resultat.message.lower()
    whitelist.assert_not_called()


def test_echec_baseline_journalise_sans_texte_exception():
    whitelist = [MagicMock()]
    decision = MagicMock()
    decision.authorized = True

    with patch(
        "scan_runner.charger_whitelist",
        return_value=whitelist,
    ), patch("scan_runner.TargetGate") as gate, patch(
        "scan_runner.charger_baseline",
        side_effect=FileNotFoundError("CHEMIN_INTERNE_CONFIDENTIEL"),
    ), patch(
        "scan_runner.enregistrer_evenement"
    ) as logger:

        gate.return_value.validate.return_value = decision

        resultat = lancer_scan(URL_AUTORISEE, True)

    assert resultat.success is False
    assert "Baseline indisponible" in resultat.message

    echec = logger.call_args_list[-1].kwargs
    assert echec["event"] == "scan_execution_failed"
    assert echec["details"]["stage"] == "load_baseline"
    assert echec["details"]["error_type"] == "FileNotFoundError"
    assert "CHEMIN_INTERNE_CONFIDENTIEL" not in str(echec["details"])


def test_refus_operation_reseau_journalise():
    patches, mocks, _, _ = preparer_scan()

    # Le dernier mock correspond à executer_scan.
    mocks[-1].side_effect = OperationReseauRefusee("Circuit Breaker critique")

    try:
        with patch("scan_runner.enregistrer_evenement") as logger:
            resultat = lancer_scan(URL_AUTORISEE, True)

        assert resultat.success is False

        evenements = [
            appel.kwargs["event"]
            for appel in logger.call_args_list
        ]

        assert evenements == [
            "scan_execution_started",
            "scan_execution_refused",
        ]

        details = logger.call_args_list[-1].kwargs["details"]
        assert details["reason"] == "network_operation_refused"

    finally:
        arreter_patches(patches)
