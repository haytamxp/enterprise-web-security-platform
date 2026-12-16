import os
import requests
from dotenv import load_dotenv

# Charger les variables du fichier .env
load_dotenv()

INDEXER_URL = os.getenv("WAZUH_INDEXER_URL")
INDEXER_USER = os.getenv("WAZUH_USER")
INDEXER_PASS = os.getenv("WAZUH_PASSWORD")


def fetch_alerts_from_indexer(limit=5):
    """Récupère les dernières alertes depuis l'Indexer Wazuh."""

    if not INDEXER_URL or not INDEXER_USER or not INDEXER_PASS:
        print("Erreur : configuration Wazuh incomplète dans .env")
        return []

    url = f"{INDEXER_URL}/wazuh-alerts-*/_search?size={limit}&sort=timestamp:desc"

    try:
        response = requests.get(
            url,
            auth=(INDEXER_USER, INDEXER_PASS),
            verify=False,
            timeout=10
        )

        if response.status_code == 200:
            data = response.json()
            hits = data.get("hits", {}).get("hits", [])
            return [hit["_source"] for hit in hits]

        print(f"Erreur Indexer ({response.status_code}): {response.text}")
        return []

    except requests.exceptions.SSLError as e:
        print(f"Erreur certificat TLS : {e}")
        return []
    except requests.exceptions.RequestException as e:
        print(f"Erreur de connexion à l'Indexer : {e}")
        return []


if __name__ == "__main__":
    print("Récupération des alertes depuis l'Indexer Wazuh...")
    alerts = fetch_alerts_from_indexer()

    print(f"{len(alerts)} alertes trouvées.\n")

    for alert in alerts:
        rule = alert.get("rule", {})
        agent = alert.get("agent", {})

        print(f"Date : {alert.get('timestamp')}")
        print(f"Agent : {agent.get('name')}")
        print(f"Règle : {rule.get('description')} (Niveau : {rule.get('level')})")
        print("-" * 40)