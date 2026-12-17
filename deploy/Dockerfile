# Image du builder : Python 3.13 + sec-veille et ses dépendances (PyYAML, jsonschema, Jinja2).
# Contexte de construction : la racine du dépôt (voir deploy/docker-compose.yml).
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Utilisateur non root, identifiant fixe : c'est lui qui écrit data/ et site/ sur l'hôte.
RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin secveille

WORKDIR /src
COPY pyproject.toml requirements.lock ./
COPY src ./src
# Versions figées (requirements.lock) : installation reproductible, voir docs/dependances.md
RUN pip install -c requirements.lock .

# Le dépôt est monté en lecture seule sur /repo (data/ et site/ en écriture).
USER secveille
WORKDIR /repo
ENTRYPOINT ["python", "-m", "secveille", "--root", "/repo"]
CMD ["all"]
