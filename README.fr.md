# holyprod

[English](README.md) · **Français**

**Ne cassez pas la prod.** Votre agent de code lit la production. Il n'y écrit jamais sans vous demander.

Les agents de code sont formidables, jusqu'au jour où l'un d'eux crée un compte de test dans votre vraie base, affiche votre `.env` dans la conversation, ou pousse du code dont les tests échouent. holyprod repère ce qui, dans votre projet, peut atteindre la production, et place un garde-fou devant votre agent.

```bash
npx holyprod init
```

```
What can reach production in this project:
  Firebase projects      shop-prod
  Remote hosts           db.shop.com
  Env files with values  backend/.env
  Secret variables       STRIPE_SECRET_KEY, SENDGRID_API_KEY
  Service account keys   worker/service-account.json
  ⚠ src/environments/environment.ts: the default dev server talks to the real backend

✓ wrote holyprod.config.json (review it)
✓ added the Claude Code hook to .claude/settings.json
✓ installed the holyprod skill (.claude/skills, .agents/skills)
✓ installed the git pre-push hook (.git/hooks/pre-push)
```

## Ce qu'il fait

| L'agent veut… | holyprod |
| --- | --- |
| Lire le code, lancer les tests, consulter la production sans la modifier | le laisse faire |
| `firebase deploy`, `firestore:delete`, joindre un hôte de production, un port local branché sur la production, `DROP TABLE` | **vous demande** d'abord |
| `git push` | lance d'abord vos vérifications ; si l'une échoue, bloque et renvoie les erreurs à l'agent |
| `--no-verify`, `git push --force` | **bloque** : seul un humain peut le faire |
| Lire un `.env` ou une clé de compte de service, quel que soit l'outil (`cat`, `grep`, `sed`, un interpréteur, `< .env`, les outils Read et Grep) | **bloque** : les secrets n'entrent jamais dans la conversation. Lire les noms des variables (`cut -d= -f1 .env`), déplacer ou sauvegarder le fichier restent permis |
| Pousser alors qu'un fichier de secrets est suivi par git | **bloque** : un push le publierait pour de bon |

Les vérifications tournent avec chaque secret de production mis à **chaîne vide**. Pas supprimé : dotenv recharge depuis `.env` une variable absente, et un test « sans clés » enverrait alors de vrais e-mails.

La skill apprend à l'agent ce qu'un hook ne peut pas voir : s'arrêter quand le serveur de test ne démarre pas au lieu de se rabattre sur le vôtre, ne jamais nettoyer de lui-même des données de production, laisser un commentaire `⚠️ POURQUOI` derrière lui.

## Configuration

`holyprod.config.json`, généré par `init` :

```json
{
  "prod": { "firebaseProjects": ["shop-prod"], "hosts": ["db.shop.com"], "ports": [4200] },
  "secrets": { "blank": ["STRIPE_SECRET_KEY"], "envFiles": ["backend/.env"] },
  "checks": [
    { "name": "lint", "run": "npm run lint" },
    { "name": "test", "run": "npm test" },
    { "name": "backend", "run": "npm test", "cwd": "backend" }
  ]
}
```

Les projets Firebase dont l'identifiant commence par `demo-` n'existent que dans l'émulateur : ils ne sont jamais traités comme de la production.

## Agents

- **Claude Code** : hook + skill, installés par `init`.
- **Codex, Gemini CLI, Cursor, Copilot** : la skill est installée dans `.agents/skills/` ; le hook git pre-push protège chaque push, quel que soit l'agent.

## Limites

holyprod filtre des commandes : c'est un filet de sécurité, pas un bac à sable. Un agent décidé à contourner peut encore trouver un détour, par exemple écrire un script dans un fichier puis l'exécuter. La skill, et un agent qui la respecte, couvrent le reste. Si vos données sont critiques, gardez aussi des accès de production en lecture seule pour l'agent.

## Né d'un vrai projet

holyprod est extrait des règles qui ont permis à un développeur seul de construire un ERP de 54 modules avec Claude Code sans casser la production.

## Licence

MIT
