"""The words of the drafted letters, in English, French, Spanish and German.

Written as templates by hand, not machine translated. Each language uses the
same placeholders; dates are formatted the way that reader writes them.
"""

from __future__ import annotations

LANGUAGES = ("en", "fr", "es", "de")
DATE_FORMATS = {"en": "%Y-%m-%d %H:%M UTC", "fr": "%d/%m/%Y à %H:%M UTC", "es": "%d/%m/%Y a las %H:%M UTC",
                "de": "%d.%m.%Y um %H:%M UTC"}

TEXT: dict[str, dict[str, str]] = {
    "en": {
        "unknown_time": "an unknown time",
        "our_org": "our organisation",
        "one_of_ours": "one of our mailboxes",
        "about": " The messages were about:{subjects}\n",
        "reach": "\nYou can reach us at {contact}.\n",
        "between": " between {first} and {last}",
        "starting": ", starting {first}",
        "imitated_subject": "Someone is imitating {domain} in email to {org}",
        "imitated_intro": "Hello,\n\nWe are writing from {org} to let you know that someone has been emailing our staff from "
                          "{imitator}, a domain made to look like yours ({domain}), starting {first}.",
        "imitated_ask": "\nWe are checking whether any of them were acted on. Two things we would ask of you:\n\n"
                        "1. Please confirm your bank details with us by phone, on a number we both already have, before we "
                        "make the next payment to you.\n"
                        "2. The sender knew enough about our business with you to write convincingly. It is worth checking "
                        "whether one of your own mailboxes has been accessed.\n",
        "imitated_close": "\n\nThank you,\n{org}\n",
        "received_subject": "Please ignore payment instructions sent from {org} email",
        "received_intro": "Hello,\n\nAn unauthorised person had access to an email account at {org}",
        "received_mid": ". You received mail from {senders} during that time",
        "received_body": "\nPlease do not act on any request in those messages to pay, change bank details, open attachments "
                         "or sign in. If you need to confirm anything we sent, call us on a number you already have, not one "
                         "from an email.\n\nIf you have already made a payment based on one of these messages, contact your "
                         "bank's fraud line today and ask them to recall it. The sooner, the better the chance.\n",
        "received_close": "\n\nWe are sorry for the trouble.\n{org}\n",
        "staff_subject": "Security notice: suspicious email to watch out for",
        "staff_intro": "Hello,\n\nWe are dealing with an email security incident at {org}. Please read this before you open, "
                       "answer or act on any of the messages below.\n",
        "staff_accounts": "* Messages from {accounts}{between} may have been sent by an attacker, not by your colleague. "
                          "Don't open their links or attachments, and don't act on payment or bank-detail requests in them.",
        "staff_lure": "* The email from {sender} with the subject \"{subject}\" ({received}) is a phishing email. If you "
                      "clicked its link and entered your password, tell us now. Then delete it.",
        "staff_lookalike": "* Mail from {domain} imitates {imitates}. Don't reply to it or pay anything it asks for. Call "
                           "the real company on a number you already have.",
        "staff_close": "\nIf you did any of these things, don't be embarrassed: tell us{contact} so we can act quickly."
                       "\n\nThank you.\n",
        "staff_contact": " ({contact})",
    },
    "fr": {
        "unknown_time": "une date inconnue",
        "our_org": "notre organisation",
        "one_of_ours": "l'une de nos boîtes mail",
        "about": " Les messages portaient sur :{subjects}\n",
        "reach": "\nVous pouvez nous joindre à {contact}.\n",
        "between": " entre le {first} et le {last}",
        "starting": ", à partir du {first}",
        "imitated_subject": "Quelqu'un usurpe {domain} dans des e-mails envoyés à {org}",
        "imitated_intro": "Bonjour,\n\nNous vous écrivons de la part de {org} pour vous signaler que, depuis le {first}, "
                          "quelqu'un écrit à nos équipes depuis {imitator}, un domaine conçu pour ressembler au vôtre "
                          "({domain}).",
        "imitated_ask": "\nNous vérifions si l'un de ces messages a été suivi d'effet. Nous vous demandons deux choses :\n\n"
                        "1. Merci de nous confirmer vos coordonnées bancaires par téléphone, à un numéro que nous connaissons "
                        "déjà l'un et l'autre, avant notre prochain paiement.\n"
                        "2. L'expéditeur en savait assez sur nos échanges pour être crédible. Il serait prudent de vérifier "
                        "qu'aucune de vos propres boîtes mail n'a été consultée par un tiers.\n",
        "imitated_close": "\n\nMerci,\n{org}\n",
        "received_subject": "Ne donnez pas suite aux demandes de paiement reçues de la messagerie de {org}",
        "received_intro": "Bonjour,\n\nUne personne non autorisée a eu accès à un compte de messagerie de {org}",
        "received_mid": ". Vous avez reçu des messages de {senders} pendant cette période",
        "received_body": "\nMerci de ne donner suite à aucune demande contenue dans ces messages : paiement, changement de "
                         "coordonnées bancaires, ouverture de pièce jointe ou connexion. Pour vérifier un message de notre "
                         "part, appelez-nous à un numéro que vous connaissez déjà, jamais à un numéro figurant dans un e-mail."
                         "\n\nSi vous avez déjà effectué un paiement à la suite de l'un de ces messages, contactez dès "
                         "aujourd'hui le service fraude de votre banque et demandez le rappel des fonds. Plus vite c'est fait, "
                         "plus les chances sont grandes.\n",
        "received_close": "\n\nNous vous prions de nous excuser pour ce désagrément.\n{org}\n",
        "staff_subject": "Avis de sécurité : e-mails suspects à surveiller",
        "staff_intro": "Bonjour,\n\nNous traitons un incident de sécurité de la messagerie chez {org}. Merci de lire ce qui "
                       "suit avant d'ouvrir l'un des messages ci-dessous, d'y répondre ou d'y donner suite.\n",
        "staff_accounts": "* Les messages de {accounts}{between} ont pu être envoyés par un attaquant et non par votre "
                          "collègue. N'ouvrez ni leurs liens ni leurs pièces jointes, et ne donnez pas suite aux demandes de "
                          "paiement ou de changement de coordonnées bancaires qu'ils contiennent.",
        "staff_lure": "* L'e-mail de {sender} ayant pour objet « {subject} » ({received}) est un e-mail d'hameçonnage. Si "
                      "vous avez cliqué sur son lien et saisi votre mot de passe, prévenez-nous immédiatement, puis "
                      "supprimez-le.",
        "staff_lookalike": "* Les e-mails de {domain} imitent {imitates}. N'y répondez pas et ne payez rien de ce qu'ils "
                           "demandent. Appelez la vraie société à un numéro que vous connaissez déjà.",
        "staff_close": "\nSi vous avez fait l'une de ces choses, pas d'inquiétude : prévenez-nous{contact} pour que nous "
                       "puissions agir vite.\n\nMerci.\n",
        "staff_contact": " ({contact})",
    },
    "es": {
        "unknown_time": "una fecha desconocida",
        "our_org": "nuestra organización",
        "one_of_ours": "uno de nuestros buzones",
        "about": " Los mensajes trataban sobre:{subjects}\n",
        "reach": "\nPuede contactarnos en {contact}.\n",
        "between": " entre el {first} y el {last}",
        "starting": ", desde el {first}",
        "imitated_subject": "Alguien está suplantando {domain} en correos enviados a {org}",
        "imitated_intro": "Hola:\n\nLe escribimos desde {org} para informarle de que, desde el {first}, alguien está "
                          "escribiendo a nuestro personal desde {imitator}, un dominio creado para parecerse al suyo "
                          "({domain}).",
        "imitated_ask": "\nEstamos comprobando si se actuó en base a alguno de ellos. Le pedimos dos cosas:\n\n"
                        "1. Confírmenos sus datos bancarios por teléfono, en un número que ambos ya conozcamos, antes de "
                        "que realicemos el próximo pago.\n"
                        "2. El remitente sabía lo suficiente de nuestra relación como para resultar creíble. Conviene "
                        "comprobar si alguien ha accedido a alguno de sus propios buzones.\n",
        "imitated_close": "\n\nGracias,\n{org}\n",
        "received_subject": "No atienda instrucciones de pago enviadas desde el correo de {org}",
        "received_intro": "Hola:\n\nUna persona no autorizada tuvo acceso a una cuenta de correo de {org}",
        "received_mid": ". Usted recibió correos de {senders} durante ese periodo",
        "received_body": "\nNo atienda ninguna solicitud de esos mensajes para pagar, cambiar datos bancarios, abrir adjuntos "
                         "o iniciar sesión. Si necesita confirmar algo que le enviamos, llámenos a un número que ya tenga, "
                         "nunca a uno que aparezca en un correo.\n\nSi ya realizó un pago a raíz de uno de estos mensajes, "
                         "llame hoy mismo al servicio de fraude de su banco y pida que lo retrocedan. Cuanto antes, más "
                         "posibilidades hay.\n",
        "received_close": "\n\nLamentamos las molestias.\n{org}\n",
        "staff_subject": "Aviso de seguridad: correos sospechosos a los que prestar atención",
        "staff_intro": "Hola:\n\nEstamos gestionando un incidente de seguridad del correo en {org}. Lea esto antes de abrir, "
                       "responder o actuar sobre cualquiera de los mensajes siguientes.\n",
        "staff_accounts": "* Los mensajes de {accounts}{between} pueden haber sido enviados por un atacante y no por su "
                          "compañero. No abra sus enlaces ni adjuntos y no atienda las solicitudes de pago o de cambio de "
                          "datos bancarios que contengan.",
        "staff_lure": "* El correo de {sender} con el asunto «{subject}» ({received}) es un correo de phishing. Si hizo clic "
                      "en su enlace e introdujo su contraseña, avísenos ahora. Después, elimínelo.",
        "staff_lookalike": "* Los correos de {domain} imitan a {imitates}. No responda ni pague nada de lo que pidan. Llame "
                           "a la empresa real a un número que ya tenga.",
        "staff_close": "\nSi hizo alguna de estas cosas, no se preocupe: avísenos{contact} para que podamos actuar rápido."
                       "\n\nGracias.\n",
        "staff_contact": " ({contact})",
    },
    "de": {
        "unknown_time": "einem unbekannten Zeitpunkt",
        "our_org": "unserer Organisation",
        "one_of_ours": "einem unserer Postfächer",
        "about": " Die Nachrichten betrafen:{subjects}\n",
        "reach": "\nSie erreichen uns unter {contact}.\n",
        "between": " zwischen dem {first} und dem {last}",
        "starting": ", erstmals am {first}",
        "imitated_subject": "Jemand gibt sich in E-Mails an {org} als {domain} aus",
        "imitated_intro": "Guten Tag,\n\nwir schreiben Ihnen im Namen von {org}, um Sie zu informieren, dass seit dem {first} "
                          "jemand unseren Mitarbeitenden von {imitator} aus schreibt, einer Domain, die Ihrer ({domain}) "
                          "nachempfunden ist.",
        "imitated_ask": "\nWir prüfen, ob auf eine dieser Nachrichten reagiert wurde. Wir bitten Sie um zwei Dinge:\n\n"
                        "1. Bitte bestätigen Sie uns Ihre Bankverbindung telefonisch, unter einer Nummer, die wir beide "
                        "bereits kennen, bevor wir die nächste Zahlung an Sie leisten.\n"
                        "2. Der Absender wusste genug über unsere Geschäftsbeziehung, um überzeugend zu schreiben. Es lohnt "
                        "sich zu prüfen, ob auf eines Ihrer eigenen Postfächer zugegriffen wurde.\n",
        "imitated_close": "\n\nVielen Dank\n{org}\n",
        "received_subject": "Bitte ignorieren Sie Zahlungsanweisungen aus dem E-Mail-Konto von {org}",
        "received_intro": "Guten Tag,\n\neine unbefugte Person hatte Zugriff auf ein E-Mail-Konto von {org}",
        "received_mid": ". In diesem Zeitraum haben Sie E-Mails von {senders} erhalten",
        "received_body": "\nBitte reagieren Sie auf keine Aufforderung in diesen Nachrichten, etwas zu bezahlen, "
                         "Bankverbindungen zu ändern, Anhänge zu öffnen oder sich anzumelden. Wenn Sie etwas von uns "
                         "bestätigen möchten, rufen Sie uns unter einer Nummer an, die Sie bereits haben, nicht unter einer "
                         "aus einer E-Mail.\n\nWenn Sie aufgrund einer dieser Nachrichten bereits eine Zahlung geleistet "
                         "haben, wenden Sie sich noch heute an die Betrugsabteilung Ihrer Bank und bitten Sie um einen "
                         "Rückruf der Zahlung. Je früher, desto besser die Chancen.\n",
        "received_close": "\n\nWir bitten die Unannehmlichkeiten zu entschuldigen.\n{org}\n",
        "staff_subject": "Sicherheitshinweis: verdächtige E-Mails, auf die Sie achten sollten",
        "staff_intro": "Hallo,\n\nwir bearbeiten derzeit einen E-Mail-Sicherheitsvorfall bei {org}. Bitte lesen Sie dies, "
                       "bevor Sie eine der unten genannten Nachrichten öffnen, beantworten oder darauf reagieren.\n",
        "staff_accounts": "* Nachrichten von {accounts}{between} wurden möglicherweise von einem Angreifer gesendet, nicht "
                          "von Ihrer Kollegin oder Ihrem Kollegen. Öffnen Sie keine Links oder Anhänge daraus und reagieren "
                          "Sie nicht auf Zahlungs- oder Bankdatenanfragen darin.",
        "staff_lure": "* Die E-Mail von {sender} mit dem Betreff „{subject}“ ({received}) ist eine Phishing-E-Mail. Wenn Sie "
                      "auf den Link geklickt und Ihr Passwort eingegeben haben, sagen Sie uns sofort Bescheid. Löschen Sie "
                      "sie danach.",
        "staff_lookalike": "* E-Mails von {domain} imitieren {imitates}. Antworten Sie nicht darauf und zahlen Sie nichts, "
                           "was dort verlangt wird. Rufen Sie das echte Unternehmen unter einer Nummer an, die Sie bereits "
                           "haben.",
        "staff_close": "\nFalls Sie etwas davon getan haben, ist das kein Grund zur Scham: Sagen Sie uns Bescheid{contact}, "
                       "damit wir schnell handeln können.\n\nVielen Dank.\n",
        "staff_contact": " ({contact})",
    },
}
