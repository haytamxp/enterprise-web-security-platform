
#!/usr/bin/env python3
"""
Dashboard web — module P1 Offensive Security.
Intégration du Bridge ARTEX avec les contrôles P1.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from flask import Flask, jsonify, render_template, request

from core import (
    charger_whitelist,
    journaliser,
    lire_scan_results,
    lire_hypotheses,
)

from target_gate import validate_target
from simulation import SCENARIOS

from simulation_live import (
    NB_REQUETES_MAX,
    GestionnaireSimulation,
    ParametresInvalides,
    SimulationDejaEnCours,
)

from artex_bridge_integration import P1ArtexIntegration
from artex_bridge_server import create_server


app = Flask(__name__)
gestionnaire = GestionnaireSimulation()

integration = None
bridge_server = None
bridge_thread = None
integration_lock = threading.RLock()


def integration_active() -> bool:
    return os.getenv("P1_ARTEX_BRIDGE_ENABLED", "0") == "1"


def get_integration(whitelist=None):
    """Initialisation unique et différée de l'intégration P1/ARTEX."""

    global integration

    with integration_lock:
        if integration is not None:
            return integration

        if whitelist is None:
            whitelist = charger_whitelist()

        if not os.getenv("P1_ARTEX_BRIDGE_TOKEN"):
            raise RuntimeError(
                "P1_ARTEX_BRIDGE_TOKEN n'est pas configuré."
            )

        baseline_path = (
            Path(__file__).resolve().parent
            / "data"
            / "baseline.json"
        )

        integration = P1ArtexIntegration(
            whitelist=whitelist,
            baseline_path=str(baseline_path),
        )

        return integration


def start_bridge_server():
    """Démarre et vérifie le serveur Bridge P1/ARTEX."""

    global bridge_server, bridge_thread

    if not integration_active():
        app.logger.warning("P1 ARTEX Bridge désactivé.")
        return

    if bridge_thread is not None and bridge_thread.is_alive():
        app.logger.info("P1 ARTEX Bridge déjà actif.")
        return

    try:
        current_integration = get_integration()
        docker_mode = (
            os.getenv("P1_ARTEX_BRIDGE_DOCKER", "0") == "1"
        )

        bridge_server = create_server(
            current_integration.bridge,
            host="0.0.0.0" if docker_mode else "127.0.0.1",
            port=8765,
            allow_docker=docker_mode,
        )

        bridge_thread = threading.Thread(
            target=bridge_server.serve_forever,
            name="P1-Artex-Bridge",
            daemon=True,
        )

        bridge_thread.start()
        bridge_thread.join(timeout=0.5)

        if not bridge_thread.is_alive():
            raise RuntimeError(
                "Le thread du Bridge ARTEX s'est arrêté."
            )

        app.logger.info(
            "P1 ARTEX Bridge actif sur %s:%s",
            *bridge_server.server_address,
        )

    except Exception:
        app.logger.exception(
            "Échec du démarrage du Bridge P1/ARTEX."
        )

        if bridge_server is not None:
            bridge_server.server_close()
            bridge_server = None

        bridge_thread = None
        raise


@app.route("/", methods=["GET", "POST"])
def index():

    resultat = None

    if request.method == "POST":

        url = request.form.get("url", "").strip()
        confirme = request.form.get("autorisation") == "on"

        session_id = None

        try:
            whitelist = charger_whitelist()

            autorise, raison = validate_target(
                url=url,
                user_confirmed=confirme,
                whitelist=whitelist,
            )

            # Une session ARTEX est créée uniquement après
            # validation de la cible et confirmation humaine.
            if autorise and integration_active():

                current_integration = get_integration(whitelist)

                session_id = (
                    current_integration.sessions.issue_session(
                        target=url,
                        human_confirmed=True,
                    )
                )

                raison += (
                    " Session ARTEX créée. "
                    "Elle est temporaire et à usage unique."
                )

        except Exception:
            app.logger.exception(
                "Erreur pendant la validation P1/ARTEX."
            )

            autorise = False
            session_id = None
            raison = (
                "REFUSÉ : erreur pendant l'initialisation "
                "ou la validation de l'intégration P1/ARTEX."
            )

        resultat = {
            "autorise": autorise,
            "raison": raison,
            "url": url,
            "session_id": session_id,
        }

        journaliser(
            url,
            confirme,
            autorise,
            raison,
            source="web",
        )

    return render_template(
        "index.html",
        resultat=resultat,
    )


@app.route("/scan-results")
def scan_results():

    resultats = lire_scan_results()

    return render_template(
        "scan_results.html",
        resultats=resultats,
    )


@app.route("/hypotheses")
def hypotheses():

    liste = lire_hypotheses()

    return render_template(
        "hypotheses.html",
        hypotheses=liste,
    )


# --------------------------------------------------
# Santé de la cible — simulation uniquement
# --------------------------------------------------

@app.route("/sante")
def sante():

    scenarios = [
        {
            "nom": nom,
            "description": desc,
        }
        for nom, (desc, _) in sorted(SCENARIOS.items())
    ]

    return render_template(
        "sante.html",
        scenarios=scenarios,
        nb_requetes_max=NB_REQUETES_MAX,
    )


@app.route("/sante/etat")
def sante_etat():

    return jsonify(gestionnaire.instantane())


@app.route("/sante/lancer", methods=["POST"])
def sante_lancer():

    scenario = request.form.get("scenario", "")

    try:
        nb_requetes = int(
            request.form.get("requetes", "40")
        )

    except ValueError:
        return jsonify(
            erreur="Le nombre de requêtes doit être un entier."
        ), 400

    try:
        gestionnaire.demarrer(
            scenario,
            nb_requetes,
        )

    except SimulationDejaEnCours as e:
        return jsonify(erreur=str(e)), 409

    except ParametresInvalides as e:
        return jsonify(erreur=str(e)), 400

    except (FileNotFoundError, ValueError) as e:
        return jsonify(erreur=str(e)), 500

    return jsonify(ok=True)


@app.route("/sante/arreter", methods=["POST"])
def sante_arreter():

    return jsonify(
        arrete=gestionnaire.arreter()
    )


if __name__ == "__main__":

    if integration_active():
        start_bridge_server()

    app.run(
        host="127.0.0.1",
        debug=False,
        port=5000,
    )
