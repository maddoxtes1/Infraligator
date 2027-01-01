# Modèle de menace d'Infraligator

## Ce qui est protégé

Les machines enrôlées. Un attaquant qui prend le dashboard ne doit pas pouvoir y exécuter quoi que ce soit.

## Qui peut quoi

| L'attaquant a… | Il peut | Il ne peut pas |
|---|---|---|
| Accès réseau au dashboard | Voir la page de connexion, bloquer la connexion par des essais ratés (30 min au plus à la fois) | Entrer sans mot de passe **et** passkey (ou code à 6 chiffres) |
| Accès réseau à un agent | Rien : mTLS, et une seule adresse IP acceptée | Lire l'état, envoyer une action |
| Le cookie de session | Lire ce qui est affiché, pendant 12 h au plus | Changer un réglage, lire des journaux de conteneur, agir |
| La clé de session de 15 min (page piratée) | Démarrer, arrêter et redémarrer des conteneurs, lire les journaux et les configs (jamais les valeurs cachées), changer les réglages du dashboard | Mettre à jour, déployer, supprimer, ouvrir un terminal, changer les clés |
| **Le serveur du dashboard** | Tout lire de ce que les agents envoient. Voir et détourner un terminal que **tu** as ouvert. Servir une page qui **ment** sur ce que tu signes (voir plus bas). Éteindre et allumer tes VM, **si** tu lui as donné la clé Proxmox prévue pour ça | Fabriquer une signature, rejouer une action, viser une autre machine |
| Le compte du service `infra-agent` d'une machine | Accéder à Docker, ce qui équivaut à root sur cette machine | Faire accepter une action : la partie root revérifie chaque signature |
| La clé de publication | Signer une fausse version. Un agent demande aussi ta signature ; un dashboard qui fait confiance à cette clé peut l'installer dès que tu appuies sur « Mettre à jour » | L'envoyer à tes machines sans toi |
| Le compte GitHub du projet | Empêcher de voir une nouvelle version, ou remplacer la page et le code source | Faire accepter un faux programme : la clé de publication n'y est pas |

## Les trois limites à connaître

1. **Un dashboard piraté sert aussi la page web.** Il pourrait afficher « redémarrer X » et faire signer « déployer Y ». La passkey ne montre pas le contenu signé. Pour fermer cette porte : ajoute une clé `infra-sign` et coche « Niveau critique seulement avec infra-sign ». L'action s'affiche alors dans ton terminal, hors de portée du dashboard. Le niveau *sensible* reste signé dans le navigateur.
2. **Les agents ont accès à Docker.** C'est nécessaire pour lire l'état des conteneurs, et cela vaut root sur la machine. D'où : mTLS, une seule adresse acceptée, aucune commande libre, code court.
3. **Une nouvelle machine reçoit son agent du dashboard.** La commande contient l'empreinte du fichier : personne sur le réseau ne peut le remplacer. Mais un dashboard déjà piraté pourrait donner un faux agent aux machines ajoutées **après**. La commande qui prend l'agent sur GitHub ne change rien à ça, car c'est aussi le dashboard qui l'affiche. Pour l'éviter, copie toi-même l'agent, vérifie sa signature, et utilise la commande courte (« Le programme est déjà sur la machine »). Les machines déjà ajoutées ne sont pas concernées : une mise à jour doit être signée par la clé de publication.

## Les deux passkeys au même endroit

La passkey de connexion et celle de signature sont toujours deux clés différentes : celle de connexion ne peut jamais signer, et les machines la refusent. Tu peux quand même garder les deux dans le même gestionnaire, comme Bitwarden.

- **Ce que tu perds** : quelqu'un qui ouvre ce gestionnaire a les deux. Il ne lui manque que le mot de passe du dashboard pour entrer et tout faire.
- **Quoi faire** : ne garde pas ce mot de passe dans le même gestionnaire, et protège le gestionnaire par une double vérification. Le plus sûr reste une clé matérielle ou un autre appareil pour la signature.

## Accès par adresse IP

Les navigateurs refusent les passkeys sur une adresse IP ou avec un certificat maison. Dans ce mode, elles sont remplacées par un code à 6 chiffres (connexion) et une phrase secrète (actions). C'est plus simple à installer, et moins solide :

| | Avec un nom et des passkeys | Par adresse IP |
|---|---|---|
| Faux site qui imite le dashboard | La passkey ne répond pas | Mot de passe, code et phrase peuvent être volés. Regarde l'empreinte à la première visite, et méfie-toi si l'avertissement du navigateur **revient** |
| Base ou sauvegarde du dashboard volée | Rien à en tirer | La clé de signature y est, chiffrée par la phrase (PBKDF2, 600 000 tours) : une phrase courte ou connue peut se deviner |
| Serveur du dashboard pris | Peut mentir sur **une** action que tu signes | Peut en plus voler la phrase quand tu la tapes, puis signer **seul**, jusqu'à ce que tu changes les clés sur chaque machine |

Le mot de passe et la phrase ne sont jamais envoyés au serveur : la page en envoie une preuve dérivée. Pour fermer la dernière ligne, ajoute une clé `infra-sign` et coche « Niveau critique seulement avec infra-sign ».

## Nom interne et certificat fait par le serveur

Le certificat racine que tu ajoutes sur tes appareils ne vaut que pour **un seul nom** et ce qui est dessous : en `.internal`, en `.home.arpa`, ou un sous-domaine à toi.

- **Si sa clé est volée**, quelqu'un peut imiter ce nom-là, et aucun autre site. Il doit en plus contrôler ton réseau ou ton DNS.
- **Seul root peut lire cette clé.** Le dashboard ne le peut pas.
- **La page web ne donne jamais de commande à coller** pour ajouter le certificat, parce que ton navigateur ne peut pas encore la vérifier. Les commandes viennent du terminal du serveur.

## VPN inclus

Il est facultatif. C'est WireGuard, celui du système, réglé par une commande lancée en root.

- **Il mène seulement au dashboard et à son DNS.** Un téléphone volé, ou un appareil qui change ses réglages, n'atteint ni les autres ports du serveur, ni le reste du réseau. Il lui faut encore le mot de passe et la passkey.
- **Le dashboard ne peut pas ajouter un appareil.** Seul root le peut, dans le terminal du serveur. Seul root lit aussi les clés du VPN.
- **La clé d'un appareil n'est jamais gardée sur le serveur.** Elle est affichée une fois. Qui photographie ce QR code peut entrer dans le VPN : retire l'appareil si tu as un doute, son accès est coupé tout de suite.
- **Le port UDP ouvert ne répond pas à un inconnu.** Une faille de WireGuard dans le noyau resterait possible : garde le système à jour.
- **Le DNS du VPN répond aussi aux autres questions de l'appareil**, avec le DNS du serveur. L'appareil peut donc connaître des noms de ton réseau, et ton DNS voit les sites qu'il cherche.
- **Ces clés ne sont pas dans la sauvegarde du dashboard.** Sur un nouveau serveur, chaque appareil est à refaire.

## Agent sur un hôte Proxmox

Il est facultatif, en plus de la clé API en lecture seule.

- **Il lit seulement ses mesures, sa santé et son journal.** Il refuse toute action, même bien signée, tout terminal et toute mise à jour à distance.
- **Il tourne sans root**, sans accès à la configuration du cluster (`/etc/pve`) ni aux disques des VM.

## Catalogue d'apps Unraid

Il vient d'Internet, et tout le monde peut y proposer une app. Le dashboard ne lui fait donc pas confiance.

- **Il sert seulement à remplir les cases.** Rien ne s'installe sans ta signature, et la machine revérifie tout avant d'écrire.
- **Une app qui demande plus de droits** exige une signature de niveau critique.
- **Les « Extra Parameters » sont montrés, mais jamais appliqués.** Les plugins sont exclus.
- **Ça ne dit pas si l'app est sûre.** Regarde qui la publie avant de signer.

## Choix d'un dossier d'Unraid

Pour remplir les cases d'un docker, l'agent peut montrer les dossiers d'Unraid.

- **Il donne seulement des noms de dossiers, dans `/mnt`.** Jamais un fichier, un contenu, un dossier caché ni un lien symbolique.
- **Il faut signer pour ouvrir les cases d'un docker.** Cette signature permet ensuite de lire ces noms pendant 30 minutes. Un dashboard piraté pourrait donc les lire pendant ce temps, sans rien changer.
- **Un dossier est créé seulement par une action signée.** Comme avec la page Docker d'Unraid, tous les comptes de la machine peuvent y écrire.
- **Une limite reste, comme avec la page d'Unraid.** Docker ouvre lui-même le dossier quand le docker démarre. Un autre docker déjà piraté, qui peut écrire juste au-dessus, pourrait à ce moment-là le remplacer par un lien vers un autre dossier.

## Terminal d'un docker

- **Il faut signer à chaque ouverture**, au niveau critique, avec une clé qui peut tout faire. L'accès ouvert ne sert qu'une fois et expire en 60 secondes.
- **Il est refusé si le docker peut commander la machine** : docker privilégié, accès à Docker lui-même, à un dossier du système, aux processus de la machine ou à un appareil sensible. Cette liste ne peut pas tout prévoir.
- **Le bouton est caché si l'image n'a pas de shell.** L'agent demande seulement à Docker si `/bin/sh` existe : rien n'est lancé dans le docker, et rien n'en est lu.
- **Il se ferme** après 15 minutes sans rien taper, et après 2 heures au plus. Le journal garde l'ouverture et la fermeture, jamais ce qui est tapé.

## Docker sur une machine Linux

- **Docker n'est installé que si tu coches la case**, avec les paquets signés de ta distribution. Aucun dépôt n'est ajouté et aucun script d'Internet n'est lancé. Si la distribution ne le fournit pas, la machine se relie sans lui.
- **Parler à Docker, c'est presque être root.** Le service réseau de l'agent rejoint le groupe de Docker pour lire les conteneurs. S'il était piraté, il pourrait donc prendre la machine. C'était déjà vrai quand Docker était là avant l'agent.
- **Docker installé plus tard est vu tout seul** : un petit service root ajoute alors ce groupe au service réseau, et rien d'autre. Pour l'empêcher : `systemctl disable --now infra-agent-docker.path`. Un service réseau changé à la main n'est pas touché.

## TrueNAS

- Aucun programme n'y est installé : tout passe par son API, toujours en HTTPS avec le certificat choisi à l'ajout. Un autre certificat, et la clé ne part pas.
- La clé doit appartenir à un compte qui ne peut que lire (« Readonly Admin »). Le dashboard regarde les droits que TrueNAS annonce, **à l'ajout et à chaque relevé** : un seul droit de trop, l'accès au terminal web, ou une réponse pas claire, et il s'arrête sans rien demander d'autre.
- Il ne sait demander que huit lectures, écrites dans le code. Un dashboard piraté pourrait en demander d'autres avec la même clé : c'est pour ça que ses droits comptent. « Readonly Admin » lit presque toute la configuration, sauf les secrets, que TrueNAS cache lui-même.
- Le numéro de série de la machine et des disques, et la licence, ne sont pas gardés.

## Terminal d'Unraid

- **Il est fermé au départ.** On le permet seulement dans la page du plugin, sur Unraid, jamais à distance.
- **Il faut signer à chaque ouverture**, puis taper le mot de passe root. Après 3 erreurs, il faut signer de nouveau.
- **Un dashboard piraté pourrait lire ce mot de passe root** quand tu le tapes, et taper à ta place pendant que le terminal est ouvert. Ce mot de passe ouvre aussi la page d'Unraid. Si tu as un doute, change-le depuis Unraid.

## SSH installé avec une machine

C'est une case à cocher, pour que le terminal marche tout de suite.

- **Aucun mot de passe et pas de root.** Seul le compte du terminal peut entrer, et seulement depuis l'adresse du dashboard. Ces règles sont écrites avant l'installation de SSH.
- **Un serveur SSH déjà présent garde ses propres règles.** S'il accepte les mots de passe, il continue.

## Versions en test et versions retirées

- **Une version en test est marquée dans la liste signée.** Quelqu'un qui volerait le compte GitHub ne pourrait pas la faire passer pour une version vérifiée. Un dashboard normal la refuse. Un dashboard piraté pourrait l'accepter, mais elle reste signée par la clé du projet.
- **Une version où une faille est trouvée est retirée** : elle n'est plus proposée, et ceux qui l'ont reçoivent une alerte. Un compte GitHub volé pourrait cacher un retrait que ton dashboard n'a pas encore vu.

## Journal d'Unraid

Unraid efface ses journaux à chaque redémarrage. La fin du journal d'audit est donc notée sur la clé USB, une fois par minute au plus. Un journal effacé sans redémarrage donne une alerte, sauf si quelqu'un déjà root sur Unraid change aussi cette note. Les lignes d'avant un redémarrage sont perdues, et une coupure de courant peut faire oublier la dernière minute.

## Mesures

- Signature liée à la machine, à l'action, à la cible, aux paramètres, à un nombre unique et à 2 minutes. Une horloge non synchronisée fait refuser toute signature.
- La liste des clés autorisées vit sur chaque machine. Le dashboard ne peut pas la changer.
- L'agent refuse de démarrer si cette liste peut être modifiée par un autre compte que root.
- Une machine peut demander un niveau de signature plus haut que prévu pour une action, jamais plus bas.
- Une clé avec des permissions choisies ne signe que ce qui est coché. **La machine le vérifie elle-même** pour les dockers et son système. Pour allumer et éteindre une VM, Proxmox n'a qu'un seul droit (`VM.PowerMgmt`) : c'est le dashboard qui fait la différence, donc un dashboard piraté pourrait arrêter une VM.
- Aucune case ne donne le droit de gérer les clés, d'accepter un docker dangereux ou d'élargir les dossiers permis : il faut une clé qui peut tout faire. « Ouvrir un terminal » donne tout ce que ce compte peut taper : à ne pas cocher à la légère.
- Le lien entre OPNsense et sa VM peut venir de la table des voisins du dashboard, qu'un appareil du même réseau peut fausser. Il ne donne aucun droit : l'action signée montre toujours le nom et le numéro de la VM.
- L'historique d'une clé est tenu par le dashboard. Le journal de chaque machine, enchaîné par empreintes, garde aussi le nom de la clé.
- « Tout supprimer » : la machine recalcule la liste avant d'effacer. Elle refuse tout si un élément signé sert à un autre docker, touche au système, ou contient un disque monté.
- Code d'une machine à ajouter : 80 bits au hasard, un seul usage, 15 minutes. Il ne passe jamais en clair : les deux côtés prouvent qu'ils le connaissent, avec les empreintes des certificats vus. Tant qu'elle attend, la machine répond à tout le réseau sur ce port ; ensuite, à l'adresse du dashboard seulement.
- Lecture seule : une seule action signée passe quand même, `agent.update`. Il faut la signature d'une clé admise sur la machine **et** celle du projet sur un programme plus récent. Quelqu'un qui aurait les deux pourrait déjà tout faire ailleurs ; en échange, une machine en lecture seule reçoit les corrections de sécurité.
- Mettre à jour un docker d'Unraid : l'agent lance le script officiel d'Unraid avec le seul nom du conteneur, qui doit exister et avoir été créé par Unraid. Ce script relit le modèle déjà sur la clé USB : l'agent n'en écrit aucun. Signé, niveau sensible.
- Changer une version : la signature porte sur l'image, l'ancienne et la nouvelle étiquette. Seule cette étiquette change dans le compose, et une étiquette mal formée est refusée. L'ancien fichier est gardé, et remis si le docker ne tient pas debout.
- Connexion par mot de passe et code : la page demande l'un puis l'autre, mais le serveur vérifie les deux ensemble et ne dit jamais lequel est faux.
- Page Unraid : l'agent n'envoie ni l'identifiant de licence, ni un mot de passe (seulement s'il y en a un), ni un nom de fichier ouvert. Les numéros de série des disques sont envoyés au dashboard, pour reconnaître celui à changer.
- Plugin Unraid : l'agent y tourne en root, comme tous les plugins d'Unraid. Sa page n'accepte qu'une liste fermée de boutons, derrière la connexion et le jeton anti-falsification d'Unraid.
- Unraid ne vérifie pas la signature du projet, seulement l'empreinte écrite dans le `.plg`. Installé depuis GitHub, le premier programme vaut donc ce que vaut GitHub. La commande du dashboard, elle, vient de la liste signée. Le plugin n'annonce pas d'adresse de mise à jour à Unraid, exprès : les suivantes passent par la signature.
- Mise à jour du dashboard : le programme, qui n'est pas root, dépose le paquet ; une petite partie root revérifie la signature et refuse une version plus vieille. Un dashboard piraté peut donc seulement s'installer une vraie version, plus récente.
- Enrôlement : jeton de 15 minutes, preuve dans les deux sens, code à 6 chiffres comparé à l'œil.
- Templates : le compose est contrôlé par la machine, à partir d'une liste d'options permises.
- Accueil et thème : une session volée peut les changer, sans plus. Leur forme est fermée et ne contient aucune adresse. L'adresse d'un site qu'un clic ouvre demande une signature, et doit commencer par `http://` ou `https://`.
- Valeurs « cachées » : elles vont dans un fichier de la machine, lisible par root seul, et ne reviennent jamais au dashboard. Quand tu en tapes une nouvelle, elle passe par le dashboard dans l'action signée, sans être gardée ni écrite dans un journal. Un dashboard piraté à ce moment-là pourrait la voir. Un mot de passe écrit ailleurs que dans une variable (dans une commande ou une étiquette) n'est pas caché : il se voit dans la config.
- Changer un docker lancé à la main demande de nommer chaque conteneur remplacé dans l'action signée. L'ancien n'est effacé qu'une fois le nouveau en marche.
- Images : redessinées par le navigateur, puis vérifiées et nettoyées par le serveur (petit PNG seulement). Un lien n'est suivi qu'une fois, en HTTPS, jamais vers une adresse interne.
- Terminal : une signature et une clé SSH à usage unique par session, avec un compte normal. La clé n'ouvre que le shell : ni tunnel, ni transfert de fichiers. Le dashboard avertit si ce compte peut entrer dans des dossiers de stacks, et ceux qu'il crée lui sont fermés (750, groupe infra-agent). Il se ferme après 15 minutes sans rien taper et à la fin de la session.
- Journaux d'audit chaînés, un par machine et un pour le dashboard, comparables.
- Secrets chiffrés sur disque, jamais renvoyés par l'API ni écrits dans les journaux. La clé maîtresse est à côté : qui lit tout le disque lit les secrets, sauf si `INFRA_DASH_MASTER_KEY_FILE` pointe ailleurs.
- Tout ce qui est lu avant de savoir qui parle est testé avec des entrées au hasard (`scripts/fuzz.sh`).
- Politique CSP sans script en ligne, contrôle de `Host` et `Origin`, jeton CSRF, cookie `__Host-` strict.
- Certificats Proxmox, OPNsense et TrueNAS épinglés ; un jeton Proxmox ou une clé TrueNAS qui permet d'écrire est refusé. La clé facultative pour allumer et éteindre est à part, et refusée si elle permet autre chose ; chaque utilisation demande une signature et entre dans le journal.

## Hors périmètre

Un hyperviseur ou un PC d'administration piraté, le déni de service, et l'absence d'alerte quand le dashboard lui-même est éteint (il faut une surveillance extérieure).

La vérification du pare-feu (« Vérifier le pare-feu ») essaie une connexion TCP depuis la machine elle-même. Elle ne voit pas les conteneurs qui ont leur propre réseau, ni l'UDP, et une machine piratée peut mentir sur son résultat.
