# How good is the email check on tricks it hasn't seen?

Not good enough to trust when it finds nothing. That is why it never says an email is safe.

The check scores full marks on the examples it was built with, which says little. So three more batches were written afterwards, each with 16 frauds and 15 or 16 ordinary emails in new words, and scored once before anything was changed.

| Batch | What was in it | Frauds questioned, first try | Ordinary mail questioned, first try |
| --- | --- | --- | --- |
| 1 | The usual frauds in new words: bank changes, payroll, gift cards, fake sign-ins, blackmail | 8 of 16 | 1 of 15 |
| 2 | More of the same, plus fake receipts, bounced cheques and "I lost my phone" | 9 of 16 | 1 of 16 |
| 3 | Kinds of fraud the check had no rule for at all: romance, rentals, prizes, parcel mules, wallet phrases | 0 of 16 | 0 of 16 |

"Questioned" means it said "Check before you act" or "Do not act on this email".

## What changed because of it

* Rules were added for every miss. All 48 frauds are now questioned, and they run as tests. **That is not a new score.** Once a rule is written for an example, the example stops measuring anything.
* When nothing matches, the answer is now "No known trick found. That is not the same as safe." It names what the email wants from you, such as opening a link or paying, and how to check first. It used to say "No red flags found", next to a green bar.

## What this doesn't show

Every email here was written for this project by the same hand that wrote the rules. None has real mail headers, which the check relies on when it has them. It has not been measured on a public collection of real fraud mail. You can measure it on yours: save your junk folder as `.mbox` or `.eml` files and run `case-zero email ./junk`. Nothing leaves your computer. The emails are in [`responder/tests/data/unseen_emails.json`](../../responder/tests/data/unseen_emails.json).
