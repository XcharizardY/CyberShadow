# Company chat

CyberShadow creates one private room for every existing company group. The Admin page remains the source of truth for group creation and membership. People can see and send messages only while they belong to that group; there is no administrator-wide read bypass. Removing someone from a group takes effect on the next request.

People can also start a one-to-one chat with an active coworker when they currently share a company group. The app keeps one conversation for each pair. The shared-group requirement is checked when people are listed, a direct chat is opened, and every message is read or sent. If either coworker leaves all shared groups or their account is disabled, the conversation becomes unavailable. If they later share a group again, the existing conversation is available again.

Message bodies use the same application-layer content key as the company file library and are stored inside the SQLCipher-encrypted database. Each body is authenticated and bound to its chat and message IDs, so moving ciphertext to another message fails authentication. The chat API refuses requests until both content encryption and whole-database encryption are enabled.

Messages can link to a file the sender is allowed to read. The API checks the sender's document permission when the link is posted and rechecks every recipient when history is loaded. If a recipient later loses access, the message remains but the file link is hidden; opening a file also goes through the normal document authorization endpoint.

The current UI refreshes messages every three seconds and initially loads the newest 100 messages for a room. Use **Load older** above the conversation to page back through the rest of its history; refreshes keep loaded pages and updates. Senders can edit their messages or delete them, which clears the text and file link but leaves a “Message deleted” marker. The app does not yet support arbitrary rooms, notifications, or file uploads from chat. Use the Documents page to upload files and attach an accessible file from the message composer.
