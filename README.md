# Infraligator

**Infra + alligator.** Un dashboard à héberger chez toi, qui regroupe Proxmox, OPNsense, Unraid et tes dockers dans une seule page. Rien ne s'exécute sur tes machines sans ta signature.

> [!CAUTION]
> **Je ne recommande pas d'installer Infraligator pour le moment.** Les tests de sécurité ne sont pas terminés, et personne d'extérieur n'a encore essayé de le casser. Ce programme peut arrêter tes machines et effacer des données.
>
> Le guide d'installation sera ajouté ici quand les tests seront finis.
>
> *English: installing Infraligator is not recommended for now. Security testing is not finished, and the installation guide will be added once it is.*

**Infraligator est gratuit, et le restera.**

*Self-hosted dashboard that brings Proxmox, OPNsense, Unraid and Docker together on one page. Nothing runs on your machines without your signature. Free of charge, and always will be. The web interface is available in French and English; the documentation is in French for now.*

## Pourquoi ce projet existe

Au départ, j'avais seulement Unraid. Tout était au même endroit et je configurais tout depuis une seule page. Mais j'avais aussi des problèmes de sécurité, et c'est pour ça que je suis passé à Proxmox et OPNsense.

Le problème, c'est qu'avec Proxmox tout s'est éparpillé : une page pour les VM, une pour le pare-feu, une pour le NAS, et d'autres pour les dockers.

J'ai créé Infraligator pour retrouver ce que j'avais avec Unraid : **une seule page pour tout voir et tout gérer**, sans perdre la sécurité que j'étais venu chercher.

## Pourquoi il est aussi strict

Une page qui commande tous tes serveurs est aussi la première qu'un pirate voudrait prendre. J'ai donc voulu qu'elle soit la plus sécurisée possible, même quand c'est moins pratique :

- **Le dashboard ne peut rien exécuter seul.** Chaque action est signée par toi, et c'est la machine qui vérifie la signature.
- **Prendre le dashboard ne donne pas les machines.** Les limites sont écrites noir sur blanc dans [THREAT_MODEL.md](THREAT_MODEL.md).
- **Aucune commande libre.** Chaque machine n'accepte qu'une liste fermée d'actions.

## Est-ce que c'est pour toi ?

**Si tu ne veux pas protéger ton serveur le plus possible, ne l'installe pas.** Tu vas trouver qu'il demande trop de choses, et d'autres dashboards seront plus simples.

**Si tu ne veux pas utiliser les passkeys, ne l'installe pas non plus.** Une passkey est une clé gardée par ton téléphone, ton ordinateur ou une clé USB. Il en faut une pour te connecter, en plus du mot de passe, et une autre pour signer les actions. Elle ne marche que sur l'adresse où tu l'as créée : un faux site qui imite le dashboard ne peut pas s'en servir, alors qu'il pourrait voler un mot de passe.

**Une passkey ne protège pas de tout.** Un virus sur ton ordinateur, ou quelqu'un qui entre dans le gestionnaire de mots de passe où elle est gardée, peut quand même faire des dégâts. Protège aussi tes appareils.

| | Par un nom, avec passkeys | Par adresse IP |
|---|---|---|
| | **Recommandé** | **Possible, mais pas recommandé** |
| Pour te connecter | Mot de passe et passkey | Mot de passe et code à 6 chiffres |
| Pour signer une action | Une autre passkey | Une phrase secrète |
| Face à un faux site | La passkey ne marche pas dessus | Il peut voler le mot de passe, le code et la phrase |

## Jamais sur Internet, seulement par un VPN

**Le dashboard ne doit pas être accessible depuis Internet.** Pas de port ouvert vers lui sur ta box, pas de tunnel public (Cloudflare Tunnel, par exemple), pas de page joignable de l'extérieur.

Il doit rester sur ton réseau privé. De l'extérieur, connecte-toi d'abord à un VPN qui arrive chez toi, puis ouvre le dashboard. Infraligator ne peut pas vérifier le reste de ton réseau à ta place : c'est à toi de bien le régler.

### Le VPN inclus

Si tu n'as pas déjà un VPN, Infraligator peut installer et régler WireGuard lui-même, avec le DNS. Sur le serveur du dashboard, en root :

```
/usr/local/bin/infra-dash vpn
```

Il demande l'adresse de ta maison, puis le nom de chaque appareil, et affiche un QR code à scanner avec l'app WireGuard. Le dashboard s'ouvre ensuite par son nom, sans toucher au fichier hosts.

- **Ce qu'il te reste à faire** : rediriger un seul port de ton routeur, UDP 51820, vers ce serveur. Et si ton adresse publique change, un nom qui la suit (DDNS).
- **Il ne mène qu'au dashboard**, pas au reste de ton réseau. Le reste de ta navigation ne passe pas par lui, sauf les questions DNS.
- **Il faut un dashboard ouvert par un nom**, sur Debian ou Ubuntu. Dans un conteneur Proxmox, l'hôte doit avoir le module WireGuard : la commande te dit quoi taper s'il manque.

## Ce qu'il fait

| | Il montre | Il peut faire, avec ta signature |
|---|---|---|
| **Machine Linux** (avec l'agent) | Processeur, mémoire, disques, réseau, SMART, mises à jour en attente | Mettre à jour le système, redémarrer, ouvrir un terminal |
| **Docker** (avec l'agent) | Conteneurs et stacks, état, courbes, journaux, configuration | Installer, changer, mettre à jour, démarrer, arrêter, supprimer |
| **Unraid** (avec l'agent) | Array, parité, santé et température de chaque disque, pools, disques non assignés, partages, comptes, réseau, conteneurs | Lecture seule au départ. Si tu l'autorises : conteneurs et vérification de parité |
| **Proxmox** (par son API) | Nœuds, VM, conteneurs LXC, stockages, tâches | Démarrer, arrêter et redémarrer une VM, avec une deuxième clé |
| **OPNsense** (par son API) | Passerelles, VPN, CARP, version, mémoire, disque | Rien : lecture seule. Sa VM se redémarre par Proxmox |
| **Sites** | S'ils répondent, et en combien de temps | – |

Il envoie aussi des **alertes** (ntfy, Discord, courriel, navigateur), garde un **journal** de chaque action sur chaque machine, et fait une **sauvegarde chiffrée** chaque nuit.

**Ce qu'il ne fait pas** : créer ou supprimer une VM, changer les règles du pare-feu, lancer une commande libre, installer des mises à jour tout seul, gérer plusieurs personnes (un seul compte pour l'instant), suivre Windows ou un NAS autre qu'Unraid.

**Ce que ça installe** : un service `infra-agent` sur chaque machine. Il a accès à Docker, ce qui vaut root. Une petite partie, lancée en root, exécute les actions après avoir vérifié la signature. L'agent n'appelle jamais le dashboard et n'accepte que son adresse.

## Comment ça marche

- Un **agent** par machine lit l'état du système et exécute une liste fermée d'actions. Il n'y a aucune commande libre.
- Le **dashboard** affiche, alerte et transmet. **Il ne peut rien exécuter seul** : chaque action est signée par une passkey (ou par `infra-sign`), et c'est la machine qui vérifie la signature.
- Tout est en Rust, sans télémétrie, avec une liste fermée de dépendances ([DEPENDENCIES.md](DEPENDENCIES.md)).

Les programmes gardent des noms courts qui commencent par `infra-`.

| Partie | Rôle |
|---|---|
| `crates/infra-proto` | Format des actions, forme canonique, vérification des signatures (partagé par tous) |
| `crates/infra-common` | HTTP, TLS, certificats, journal d'audit, enrôlement |
| `crates/infra-agent` | L'agent des machines |
| `crates/infra-dash` | Le serveur du dashboard |
| `crates/infra-ui` | L'interface web (Leptos, WebAssembly) |
| `crates/infra-sign` | Signer depuis un terminal, hors du navigateur |

## Ce qui a été essayé

Pas encore utilisé au quotidien. Essayé dans un labo fait pour ça, avec les tests du projet. **Aucune personne extérieure n'a cherché de faille.** Si tu en trouves une : [SECURITY.md](SECURITY.md).

| Essayé pour de vrai | Seulement avec des imitations | Pas encore essayé |
|---|---|---|
| Installation et connexion par adresse IP, dans Chrome et Firefox | Passkeys (clés virtuelles de Chrome) | Vraies passkeys (téléphone, Bitwarden, clé USB) |
| Agent sur Debian 13 et Ubuntu 24.04 : ajout, Docker, apt, terminal, mise à jour, redémarrage. Plugin sur Unraid 7.4 : lecture et mise à jour | Mise à jour des dockers d'Unraid depuis le dashboard | SMART, Raspberry Pi |
| Lecture d'un vrai Proxmox, d'un vrai OPNsense 26.7 et d'un vrai Unraid 7.4 | Démarrer, arrêter et redémarrer une VM par Proxmox ; OPNsense qui redémarre | Haute disponibilité (CARP) sur de vrais pare-feux |
| Mise à jour d'image depuis un registre local, alertes Discord et notifications du navigateur | Alertes ntfy | Alertes par courriel et sur un téléphone |
| Entrées au hasard sur tout ce qui est lu avant de savoir qui parle (`fuzz/`) | | Audit indépendant, longue durée, grand nombre de machines |

## L'avenir du projet

**Je m'engage à maintenir Infraligator**, et à le garder gratuit.

- **Si tu m'envoies une faille ou un bug, je le corrige.** Une faille se signale en privé, jamais dans un ticket public : [SECURITY.md](SECURITY.md) explique comment. Un bug sans danger se signale dans l'onglet Issues.
- **Si tu en trouves un, ton nom est crédité** ici, une fois la correction publiée. Pour une faille, il est aussi dans la page « Merci » du dashboard. Tu choisis le nom affiché, ou tu restes anonyme.

*English: I am committed to maintaining Infraligator and fixing the vulnerabilities and bugs you report. Report vulnerabilities privately and ordinary bugs in Issues. You will be credited by the name of your choice once they are fixed.*

### Merci à ceux qui ont trouvé des failles ou des bugs

Personne pour le moment. Le premier nom sera ajouté ici.

**[Voir toutes les failles et tous les bugs trouvés et corrigés](FAILLES-ET-BUGS.md)**

### Les systèmes pas encore complètement supportés ou testés

| Système | Où ça en est |
|---|---|
| Debian 13, Ubuntu 24.04 | Supportés et essayés dans un labo. Tests de sécurité pas terminés |
| Unraid 7.4 | Supporté. Lecture et mise à jour de l'agent essayées sur un vrai Unraid. Mise à jour des dockers pas encore essayée dessus |
| Raspberry Pi et autres ARM 64 bits | Le programme existe, mais il n'a pas été essayé |
| Rocky Linux 10, Arch | Ajout, lecture et redémarrage essayés dans des conteneurs avec systemd, pas encore sur de vraies machines. Mises à jour du système pas montrées |
| Fedora, AlmaLinux, RHEL, openSUSE | Même code que Rocky et Arch, pas encore essayés. Terminal et SELinux pas essayés |
| Alpine et autres Linux sans systemd | L'agent doit être lancé à la main. Pas essayés |
| Windows, Windows Server | Pas supportés |
| OpenMediaVault | Proposé comme une Debian, pas encore essayé |
| TrueNAS, Synology | Pas supportés. Sur TrueNAS, l'agent refuse de s'installer |

Je veux en ajouter avec le temps. Je ne promets pas de date.

## Licence

**Infraligator est gratuit et le restera.** Tu peux l'utiliser, le modifier et le partager, chez toi ou dans ton entreprise. Tu ne peux pas le vendre, ni vendre un produit ou un service qui repose surtout sur lui.

*Infraligator is free of charge and always will be. You may use, modify and share it, at home or in your company. You may not sell it, or sell a product or service that is mostly Infraligator.*

Le code est visible par tous, mais ce n'est pas de l'« open source » au sens strict, qui permet la vente. Le texte exact, qui compte seul : [LICENSE](LICENSE) (Apache 2.0 avec Commons Clause). Voir aussi [NOTICE](NOTICE).
