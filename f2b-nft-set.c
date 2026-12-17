/*
 * f2b-nft-set: direct nftables set-element updates for Fail2ban.
 *
 * Netlink transaction structure follows the libnftnl set-element
 * add/delete examples (GPL-2.0-or-later, Pablo Neira Ayuso).
 * Only inet f2b-table sets prefixed addr-set- or addr6-set- are supported.
 * No ruleset or set-element dump is performed.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>

#include <libmnl/libmnl.h>
#include <libnftnl/set.h>

#define F2B_TABLE "f2b-table"
#define MAX_SET_NAME 255
#define ACK_TIMEOUT_SECONDS 5

static void usage(const char *program)
{
    fprintf(stderr, "Usage: %s add|delete addr-set-<jail>|addr6-set-<jail> IP\n", program);
}

/* Reject arbitrary nftables objects, shell metacharacters, and empty jail names. */
static int set_address_family(const char *name)
{
    const char *suffix;
    size_t length = strlen(name);
    if (length > MAX_SET_NAME)
        return -1;

    int family;
    if (strncmp(name, "addr-set-", 9) == 0) {
        family = AF_INET;
        suffix = name + 9;
    } else if (strncmp(name, "addr6-set-", 10) == 0) {
        family = AF_INET6;
        suffix = name + 10;
    } else {
        return -1;
    }

    if (!*suffix)
        return -1;
    for (const unsigned char *p = (const unsigned char *)suffix; *p; ++p) {
        if (!isalnum(*p) && *p != '_' && *p != '-' && *p != '.')
            return -1;
    }
    return family;
}

static int update_set(int add, const char *set_name, const void *key, size_t key_len)
{
    char buf[MNL_SOCKET_BUFFER_SIZE];
    struct nftnl_set *set = NULL;
    struct nftnl_set_elem *elem = NULL;
    struct mnl_nlmsg_batch *batch = NULL;
    struct mnl_socket *sock = NULL;
    struct nlmsghdr *nlh;
    uint32_t seq = (uint32_t)time(NULL);
    uint32_t portid;
    int rc = -1;
    int saved_errno = 0;

    set = nftnl_set_alloc();
    elem = nftnl_set_elem_alloc();
    if (!set || !elem) {
        saved_errno = ENOMEM;
        goto out;
    }

    nftnl_set_set_str(set, NFTNL_SET_TABLE, F2B_TABLE);
    nftnl_set_set_str(set, NFTNL_SET_NAME, set_name);
    nftnl_set_elem_set(elem, NFTNL_SET_ELEM_KEY, key, (uint32_t)key_len);
    nftnl_set_elem_add(set, elem); /* Ownership transferred to set. */
    elem = NULL;

    batch = mnl_nlmsg_batch_start(buf, sizeof(buf));
    if (!batch) {
        saved_errno = errno ? errno : ENOMEM;
        goto out;
    }
    nftnl_batch_begin(mnl_nlmsg_batch_current(batch), seq++);
    mnl_nlmsg_batch_next(batch);

    nlh = nftnl_nlmsg_build_hdr(mnl_nlmsg_batch_current(batch),
                               add ? NFT_MSG_NEWSETELEM : NFT_MSG_DELSETELEM,
                               NFPROTO_INET,
                               add ? NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK
                                   : NLM_F_ACK,
                               seq++);
    nftnl_set_elems_nlmsg_build_payload(nlh, set);
    mnl_nlmsg_batch_next(batch);

    nftnl_batch_end(mnl_nlmsg_batch_current(batch), seq++);
    mnl_nlmsg_batch_next(batch);

    sock = mnl_socket_open(NETLINK_NETFILTER);
    if (!sock || mnl_socket_bind(sock, 0, MNL_SOCKET_AUTOPID) < 0) {
        saved_errno = errno;
        goto out;
    }
    portid = mnl_socket_get_portid(sock);

    /* Never block Fail2ban indefinitely if the kernel does not reply. */
    const struct timeval timeout = { .tv_sec = ACK_TIMEOUT_SECONDS };
    if (setsockopt(mnl_socket_get_fd(sock), SOL_SOCKET, SO_RCVTIMEO,
                   &timeout, sizeof(timeout)) < 0) {
        saved_errno = errno;
        goto out;
    }

    if (mnl_socket_sendto(sock, mnl_nlmsg_batch_head(batch),
                          mnl_nlmsg_batch_size(batch)) < 0) {
        saved_errno = errno;
        goto out;
    }

    /*
     * Wait for the kernel's ACK for the element update. An ACK error is a failure.
     * Sequence 0 disables libmnl's sequence check: batch-level errors such as
     * EPERM answer the batch-begin message, not the element update. Only the
     * element update requests an ACK, so a success reply is still unambiguous.
     */
    for (;;) {
        int n = mnl_socket_recvfrom(sock, buf, sizeof(buf));
        if (n < 0) {
            saved_errno = (errno == EAGAIN || errno == EWOULDBLOCK) ? ETIMEDOUT : errno;
            goto out;
        }
        if (n == 0) {
            saved_errno = EIO;
            goto out;
        }
        int result = mnl_cb_run(buf, (size_t)n, 0, portid, NULL, NULL);
        if (result < 0) {
            saved_errno = errno;
            goto out;
        }
        if (result == MNL_CB_STOP) {
            rc = 0;
            break;
        }
    }

out:
    if (sock)
        mnl_socket_close(sock);
    if (batch)
        mnl_nlmsg_batch_stop(batch);
    if (elem)
        nftnl_set_elem_free(elem);
    if (set)
        nftnl_set_free(set);
    if (rc != 0) {
        fprintf(stderr, "f2b-nft-set: %s %s: %s\n",
                add ? "add" : "delete", set_name,
                strerror(saved_errno ? saved_errno : EIO));
    }
    return rc;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        usage(argv[0]);
        return EXIT_FAILURE;
    }
    int add;
    if (strcmp(argv[1], "add") == 0)
        add = 1;
    else if (strcmp(argv[1], "delete") == 0)
        add = 0;
    else {
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    int af = set_address_family(argv[2]);
    if (af < 0) {
        fprintf(stderr, "f2b-nft-set: unsupported set name: %s\n", argv[2]);
        return EXIT_FAILURE;
    }

    unsigned char key[sizeof(struct in6_addr)];
    if (inet_pton(af, argv[3], key) != 1) {
        fprintf(stderr, "f2b-nft-set: invalid %s host address (CIDR/ranges not accepted): %s\n",
                af == AF_INET ? "IPv4" : "IPv6", argv[3]);
        return EXIT_FAILURE;
    }

    return update_set(add, argv[2], key,
                      af == AF_INET ? sizeof(struct in_addr) : sizeof(struct in6_addr)) == 0
               ? EXIT_SUCCESS : EXIT_FAILURE;
}
