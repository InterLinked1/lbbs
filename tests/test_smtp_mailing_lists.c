/*
 * LBBS -- The Lightweight Bulletin Board System
 *
 * Copyright (C) 2023, Naveen Albert
 *
 * Naveen Albert <bbs@phreaknet.org>
 *
 * This program is free software, distributed under the terms of
 * the GNU General Public License Version 2. See the LICENSE file
 * at the top of the source tree.
 */

/*! \file
 *
 * \brief SMTP Mailing List Tests
 *
 * \author Naveen Albert <bbs@phreaknet.org>
 */

#include "test.h"
#include "email.h" /* use host file related macros */

#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>

/* Uncomment to test with actual, real DMARC policy lookups. Normally we don't require Internet access for tests, so this is disabled by default.
 * The tests should pass regardless, since failure to lookup DMARC policies fails safe to treating it as restrictive (quarantine/reject). */

/* #define TEST_WITH_REAL_DMARC_POLICIES */

static int pre(void)
{
	test_preload_module("mod_mail.so");
	test_preload_module("net_smtp.so");
	test_preload_module("mod_mimeparse.so");
	test_load_module("mod_smtp_delivery_local.so");
	test_load_module("mod_smtp_mailing_lists.so");
	test_load_module("net_imap.so");
#ifdef TEST_WITH_REAL_DMARC_POLICIES
	test_preload_module("mod_curl.so"); /* mod_smtp_filter_dmarc requires mod_curl */
	test_load_module("mod_smtp_filter_dmarc.so");
#endif

	TEST_ADD_CONFIG("mod_mail.conf");
	TEST_ADD_CONFIG("net_smtp.conf");
	TEST_ADD_CONFIG("net_imap.conf");
	TEST_ADD_CONFIG("mod_smtp_mailing_lists.conf");

	/* For the very last test: */
	TEST_ADD_CONFIG("bbs.conf"); /* For short connect() timeout */
	test_load_module("mod_sysop.so");
	TEST_RESET_MKDIR(TEST_MAIL_DIR);
	SAVE_HOSTS();
	ADD_TO_HOSTS_FILE(TEST_EMAIL_EXTERNAL_OUTGOING_LOOPBACK_DOMAIN, "192.0.2.0"); /* TEST-NET-1 */
	return 0;
}

/*! \note This differs from test_send_sample_body in a few ways */
static int send_body(int clientfd, const char *from, int html)
{
	SWRITE(clientfd, "DATA\r\n");
	CLIENT_EXPECT(clientfd, "354");
	SWRITE(clientfd, "Date: Thu, 21 May 1998 05:33:29 -0700" ENDL);
	SWRITE(clientfd, "From: ");
	write(clientfd, from, strlen(from));
	SWRITE(clientfd, ENDL);
	SWRITE(clientfd, "Subject: Next Meeting" ENDL);
	SWRITE(clientfd, "To: list1@" TEST_HOSTNAME ENDL);
	if (html) {
		SWRITE(clientfd, "Content-Type: text/html" ENDL); /* In the real world, would probably be multipart, but tests the same thing */
	}
	SWRITE(clientfd, ENDL);
	SWRITE(clientfd, "Bill:" ENDL);
	SWRITE(clientfd, "The next meeting of the board of directors will be on Tuesday." ENDL);
	SWRITE(clientfd, "John." ENDL);
	SWRITE(clientfd, "." ENDL); /* EOM */
	return 0;

cleanup:
	return -1;
}

static int handshake(int clientfd, int reset)
{
	if (reset) {
		/* We should be able to reset at any point without losing our authenticated state, or needing to re-HELO/EHLO */
		SWRITE(clientfd, "RSET" ENDL);
		CLIENT_EXPECT(clientfd, "250");
	} else {
		CLIENT_EXPECT_EVENTUALLY(clientfd, "220 ");
		SWRITE(clientfd, "EHLO " TEST_EXTERNAL_DOMAIN ENDL);
		CLIENT_EXPECT_EVENTUALLY(clientfd, "250 "); /* "250 " since there may be multiple "250-" responses preceding it */
	}
	return 0;
cleanup:
	return -1;
}

static int run(void)
{
	int clientfd, client1 = -1;
	int res = -1;

	clientfd = test_make_socket(587);
	REQUIRE_FD(clientfd);

	if (handshake(clientfd, 0)) {
		goto cleanup;
	}

	/* Log in */
	SWRITE(clientfd, "AUTH PLAIN\r\n");
	CLIENT_EXPECT(clientfd, "334");
	SWRITE(clientfd, TEST_SASL "\r\n");
	CLIENT_EXPECT(clientfd, "235");

	SWRITE(clientfd, "MAIL FROM:<" TEST_EMAIL ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	SWRITE(clientfd, "RCPT TO:<list1@" TEST_HOSTNAME ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	if (send_body(clientfd, TEST_EMAIL, 0)) {
		goto cleanup;
	}
	CLIENT_EXPECT(clientfd, "250");

	/* Verify that the email message actually exists on disk. Only our mailbox will exist so far (nobody else has logged in). */
	DIRECTORY_EXPECT_FILE_COUNT(TEST_MAIL_DIR "/1/new", 1);

	/* Check that Subject contains tag.
	 * Ironically, it's easier to do this using the IMAP protocol than it is trying to manually find and parse the file on disk ourselves. */
	CREATE_IMAP_CONNECTION(client1, TEST_USER, TEST_PASS);
	SELECT_MAILBOX(client1, "a2", "INBOX");

	/* This also tests IMAP to some extent... */
	SWRITE(client1, "a3 FETCH 1 (BODY.PEEK[HEADER.FIELDS (SUBJECT)])" ENDL);
	CLIENT_EXPECT(client1, "Subject: [My List] Next Meeting");

	/* Next test, ensure that list size restrictions work */
	if (handshake(clientfd, 1)) {
		goto cleanup;
	}
	SWRITE(clientfd, "MAIL FROM:<" TEST_EMAIL ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	SWRITE(clientfd, "RCPT TO:<small@" TEST_HOSTNAME ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	if (send_body(clientfd, TEST_EMAIL, 0)) {
		goto cleanup;
	}
	CLIENT_EXPECT(clientfd, "552");

	/* HTML emails to plain text only list should be rejected */
	if (handshake(clientfd, 1)) {
		goto cleanup;
	}
	SWRITE(clientfd, "MAIL FROM:<" TEST_EMAIL ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	SWRITE(clientfd, "RCPT TO:<list1@" TEST_HOSTNAME ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	if (send_body(clientfd, TEST_EMAIL, 1)) {
		goto cleanup;
	}
	CLIENT_EXPECT(clientfd, "550");

#define LIST_RCPT_DATA(list, fromaddr) \
	SWRITE(clientfd, "RCPT TO:" list "\r\n"); \
	CLIENT_EXPECT(clientfd, "250"); \
	SWRITE(clientfd, "DATA\r\n"); \
	CLIENT_EXPECT(clientfd, "354"); \
	SWRITE(clientfd, "Date: Thu, 21 May 1998 05:33:30 -0700" ENDL); \
	SWRITE(clientfd, "From: " fromaddr ENDL); \
	SWRITE(clientfd, ENDL); \
	SWRITE(clientfd, "Test" ENDL); \
	SWRITE(clientfd, "." ENDL); /* EOM */

	/* Ensure only authorized senders can post */
	SWRITE(clientfd, "RSET\r\n");
	CLIENT_EXPECT(clientfd, "250");
	SWRITE(clientfd, "EHLO " TEST_EXTERNAL_DOMAIN ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "250 ");
	SWRITE(clientfd, "MAIL FROM:<" TEST_EMAIL ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	LIST_RCPT_DATA("<limitedsender>", TEST_EMAIL);
	CLIENT_EXPECT(clientfd, "550"); /* Not authorized! */

	/* Send email to multiple mailboxes via a mailing list, one of which fails at delivery time.
	 * In this case, the failure is due to insufficient quota. */
	TEST_MKDIR(TEST_MAIL_DIR "/2");
	TEST_EXEC("echo '32' > " TEST_MAIL_DIR "/2/.quota"); /* Quota of 32 bytes, insufficient for delivery to mailbox 4 */

	SWRITE(clientfd, "RSET\r\n");
	CLIENT_EXPECT(clientfd, "250");
	SWRITE(clientfd, "EHLO " TEST_EXTERNAL_DOMAIN ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "250 ");
	SWRITE(clientfd, "MAIL FROM:<" TEST_EMAIL ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	LIST_RCPT_DATA("<oneandtwo>", TEST_EMAIL);

	/* Delivery to mailbox 1 will succeed, but delivery to mailbox 2 should fail due to insufficient quota.
	 * However, that is handled by a bounce and we still get a 250 at the protocol level. */
	CLIENT_EXPECT(clientfd, "250");

#define POST_TO_LIST(list, mailfrom, fromaddr) \
	SWRITE(clientfd, "RSET\r\n"); \
	CLIENT_EXPECT(clientfd, "250"); \
	SWRITE(clientfd, "EHLO " TEST_EXTERNAL_DOMAIN ENDL); \
	CLIENT_EXPECT_EVENTUALLY(clientfd, "250 "); \
	SWRITE(clientfd, "MAIL FROM:<" mailfrom ">\r\n"); \
	CLIENT_EXPECT(clientfd, "250"); \
	LIST_RCPT_DATA(list, fromaddr); \
	CLIENT_EXPECT(clientfd, "250");

	/* Test reply behavior of individual lists */
	POST_TO_LIST("<replysender>", TEST_EMAIL, TEST_EMAIL);
	SWRITE(client1, "b1 FETCH 3 (BODY.PEEK[HEADER.FIELDS (Reply-To)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "Reply-To: " TEST_EMAIL);

	POST_TO_LIST("<replylist>", TEST_EMAIL, TEST_EMAIL);
	SWRITE(client1, "c1 FETCH 4 (BODY.PEEK[HEADER.FIELDS (Reply-To)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "Reply-To: <replylist@bbs.example.com>");

	POST_TO_LIST("<ReplyBoth@Bbs.Example.Com>", TEST_EMAIL, TEST_EMAIL); /* Ensure we can post to the list, case-insensitively */
	SWRITE(client1, "c2 FETCH 5 (BODY.PEEK[HEADER.FIELDS (Reply-To)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "Reply-To: <replyboth@bbs.example.com>," TEST_EMAIL);

	/* Test that the list name comes through properly */
	POST_TO_LIST("<replysendername>", TEST_EMAIL, TEST_EMAIL);
	SWRITE(client1, "d1 FETCH 6 (BODY.PEEK[HEADER.FIELDS (Reply-To)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "Reply-To: " TEST_EMAIL);

	/* Past this point, all messages are from an external sender, only the dmarcmungetest list: */

	/* Test an external email address, which should munge the From address
	 * If TEST_WITH_REAL_DMARC_POLICIES isn't defined, mod_smtp_filter_dmarc isn't loaded, so it should fail safe with BBS_DMARC_POLICY_ERROR and munge anyways
	 * (Unless TEST_WITH_REAL_DMARC_POLICIES is defined, no DNS lookup is actually performed, in cases tests are being run offline) */
	close_if(clientfd); /* Reopen so we can pretend to be an MTA instead of MSA */
	clientfd = test_make_socket(25);
	REQUIRE_FD(clientfd);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "220 ");
	SWRITE(clientfd, "EHLO " TEST_EXTERNAL_DOMAIN ENDL);
	CLIENT_EXPECT_EVENTUALLY(clientfd, "250 ");

	POST_TO_LIST("<dmarcmungetest>", TEST_EMAIL_EXTERNAL, TEST_EMAIL_EXTERNAL);
	SWRITE(client1, "e1 FETCH 7 (BODY.PEEK[HEADER.FIELDS (Reply-To)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "Reply-To: " TEST_EMAIL_EXTERNAL);
	SWRITE(client1, "e2 FETCH 7 (BODY.PEEK[HEADER.FIELDS (From)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "From: external=" TEST_EXTERNAL_DOMAIN "@" TEST_HOSTNAME);

	POST_TO_LIST("<dmarcmungetest>", TEST_EMAIL_EXTERNAL, "External Sender <" TEST_EMAIL_EXTERNAL ">");
	SWRITE(client1, "f1 FETCH 8 (BODY.PEEK[HEADER.FIELDS (Reply-To)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "Reply-To: External Sender <" TEST_EMAIL_EXTERNAL ">");
	/* Ensure that if there was a name in the address, the munged From header still includes it
	 * If TEST_WITH_REAL_DMARC_POLICIES is defined, we'll still munge since TEST_EMAIL_EXTERNAL uses a domain with p=reject and sp=reject */
	SWRITE(client1, "f2 FETCH 8 (BODY.PEEK[HEADER.FIELDS (From)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "From: External Sender <external=" TEST_EXTERNAL_DOMAIN "@" TEST_HOSTNAME ">");

	/* Repeat, with a quoted name */
	POST_TO_LIST("<dmarcmungetest>", TEST_EMAIL_EXTERNAL, "\"External Sender\" <" TEST_EMAIL_EXTERNAL ">");
	SWRITE(client1, "g1 FETCH 9 (BODY.PEEK[HEADER.FIELDS (Reply-To)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "Reply-To: \"External Sender\" <" TEST_EMAIL_EXTERNAL ">");
	SWRITE(client1, "g2 FETCH 9 (BODY.PEEK[HEADER.FIELDS (From)])" ENDL);
	CLIENT_EXPECT_EVENTUALLY(client1, "From: \"External Sender\" <external=" TEST_EXTERNAL_DOMAIN "@" TEST_HOSTNAME ">");

	/* Manually send a message with an envelope sender of the list address,
	 * in a manner that triggers a bounce to the address. */
	close(clientfd);
	close_if(client1);
	TEST_ADD_SUBCONFIG("smtp_dsn", "net_smtp.conf"); /* has relayout=yes, that's all we need */
	TEST_CLI_COMMAND("reload net_smtp");
	TEST_CLI_COMMAND("load mod_smtp_delivery_external");

	clientfd = test_make_socket(587);
	REQUIRE_FD(clientfd);

	if (handshake(clientfd, 0)) {
		goto cleanup;
	}

	/* Log in */
	SWRITE(clientfd, "AUTH PLAIN\r\n");
	CLIENT_EXPECT(clientfd, "334");
	SWRITE(clientfd, TEST_SASL "\r\n");
	CLIENT_EXPECT(clientfd, "235");

	/* First, we have to send it to an "external" address to force it to go into queue. */
	SWRITE(clientfd, "MAIL FROM:<bouncelist@" TEST_EMAIL_EXTERNAL_OUTGOING_LOOPBACK_DOMAIN ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	SWRITE(clientfd, "RCPT TO:<bouncelist@" TEST_EMAIL_EXTERNAL_OUTGOING_LOOPBACK_DOMAIN ">\r\n");
	CLIENT_EXPECT(clientfd, "250");
	if (send_body(clientfd, TEST_EMAIL, 0)) {
		goto cleanup;
	}
	CLIENT_EXPECT(clientfd, "250");

	/* Wait for the outgoing attempt to temporarily fail and finish (will abort connect after 1 second) */
	usleep(1050000);

	/* Now that it has been accepted for what was originally an "external" domain,
	 * we modify the hosts file to make the domain loop back, so that we'll
	 * deliver the message back to ourselves and we won't reject it at RCPT TO. */
	RESET_HOSTS();
	ADD_TO_HOSTS_FILE(TEST_EMAIL_EXTERNAL_OUTGOING_LOOPBACK_DOMAIN, "127.0.0.1");
	TEST_ADD_SUBCONFIG("smtp_loopback", "mod_mail.conf");
	TEST_CLI_COMMAND("reload mod_mail");
	TEST_CLI_COMMAND("runq"); /* Need to manually run queue immediately (by default, queue execution is delayed at startup) */

	/* If we don't crash, this test succeeds (see LBBS-172) */
	usleep(100000);

	res = 0;

cleanup:
	close(clientfd);
	close_if(client1);
	RESTORE_HOSTS();
	return res;
}

TEST_MODULE_INFO_STANDARD("SMTP Mailing List Tests");
