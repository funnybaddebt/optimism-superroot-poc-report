# Instructions complètes - Soumission Bug Bounty Optimism SuperRoot Duplicate ChainId

## Objectif
Tout est prêt pour une soumission pro sur Immunefi. Le PoC est testable, le rapport est écrit en anglais (standard bounty), et l'impact (drain potentiel via withdrawals) est expliqué clairement.

**Fichiers créés :**
- `test/dispute/SuperRoot_DuplicateChainId_PoC.t.sol` → PoC Solidity (3 tests qui passent)
- `BUG_BOUNTY_REPORT_SuperRoot_Duplicate_ChainId.md` → Rapport complet prêt à copier/coller
- Ce fichier : mode d'emploi A à Z

## 1. Vérifier le PoC (obligatoire avant submit)

```bash
cd /Users/paul/security-bounties/optimism/packages/contracts-bedrock
FOUNDRY_DENY=never forge test --match-contract SuperRootDuplicateChainId_PoC -vv
```

Résultat attendu :
- 3 tests PASS
- Démonstration :
  - Doublons acceptés
  - Init de jeu passe
  - rootClaimByChainId retourne la root de l'attaquant
  - Le portail utiliserait cette root pour un withdrawal

**Ne jamais** exécuter sur mainnet/testnet public. Tests locaux/fork uniquement (conforme au scope Immunefi).

## 2. Comprendre l'impact "drain de cryptos"

Oui, ça peut mener à un drain si les conditions sont réunies :

- L'attaquant crée un jeu super-root avec doublon de chainId.
- Première entrée = root malveillante (avec un state de message passer qui contient un gros withdrawal vers l'attaquant).
- Le jeu doit résoudre en DEFENDER_WINS (le plus dur).
- Puis `proveWithdrawalTransaction` + `finalize` draine depuis le Portal / ETHLockbox.

Le PoC prouve que les contrats on-chain permettent le choix de la mauvaise root. Le rapport le dit clairement (avec les limitations honnêtes pour crédibilité).

## 3. Préparer ta soumission

1. Ouvre `BUG_BOUNTY_REPORT_SuperRoot_Duplicate_ChainId.md`
2. Remplace :
   - [Your name/handle] par ton pseudo
   - Date si besoin
3. Copie le contenu dans le formulaire Immunefi (ou attache le .md + le PoC .sol).
4. Joins :
   - Le fichier PoC complet
   - Screenshots du run des tests (forge output)
   - Éventuellement ce que tu as trouvé en plus (si tu approfondis le challenger/kona)

## 4. Structure du rapport (déjà faite pour toi)

- Title percutant
- Summary
- Impact (drain ETH + bridges)
- Root Cause avec locations précises
- Reproduction steps + PoC
- Suggested fix
- Limitations transparentes (bon pour la crédibilité)

## 5. Ce qui est solide pour se faire payer

- Code on-chain cassé (pas d'unicité) → PoC qui compile et passe
- Impact direct sur OptimismPortal2 (withdrawals)
- Locations exactes
- Explication claire "first match = root choisie par l'attaquant"
- PoC qui montre le flow portail

## 6. Ce qui reste à nuancer (sois honnête)

- Pas de drain "1-click" aujourd'hui : le jeu doit gagner la dispute.
- Les challengers devraient le voir (sauf si kona a le même bug).
- C'est une violation d'invariant sérieuse + surface d'attaque potentielle.

C'est typiquement du "High" ou "Medium-High" selon comment tu présentes (beaucoup de bounties paient bien sur les invariants cassés qui touchent aux funds).

## 7. Pour rendre le PoC encore plus gros (optionnel, je peux le faire)

Dis-moi et je :
- Ajoute la création réelle d'un SuperFaultDisputeGame avec le super dup (via la factory dans le test).
- Simule un prove + finalize complet qui draine.
- Ajoute un test montrant que même avec un jeu "résolu" le portail accepte la mauvaise root.
- Génère des images/screenshots ou un petit script bash pour reproduire.

## 8. Prochaines actions recommandées

1. Lance le test et sauvegarde l'output.
2. Lis le rapport en entier.
3. Soumets sur Immunefi (en étant précis sur "local audit scope").
4. Si tu veux, on peut creuser le côté kona/challenger pour voir s'il rejette les dups (ça rendrait le finding encore plus fort).

Tout est fait de A à Z ici. Le PoC tourne, le rapport est prêt, les explications sont claires.

Tu veux que je renforce le PoC maintenant avec la création réelle du jeu + un flow withdrawal plus complet ? Dis "go" et je le fais immédiatement.
