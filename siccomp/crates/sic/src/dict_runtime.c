extern void *malloc(unsigned long);
extern void *realloc(void *, unsigned long);
extern void free(void *);
extern void *memcpy(void *, const void *, unsigned long);
extern int memcmp(const void *, const void *, unsigned long);
/* Reclaim an owned value box by its `vowned` kind (1 = plain block, 2 = refcounted
   string). Defined in the list runtime, which is prepended whenever dict is used. */
extern void __sic_box_free(unsigned long vslot, int vowned, unsigned long vty);
struct __sic_elem_tinfo;
extern unsigned long __sic_box_clone(unsigned long vslot, int vowned, const struct __sic_elem_tinfo *ti);

typedef struct __sic_dent {
    unsigned long hash;
    unsigned long a;     /* int value / string byte pointer / address */
    unsigned long b;     /* string length (0 otherwise) */
    unsigned long vty;   /* value type-info pointer (0 for a plain scalar) */
    unsigned long vslot; /* value slot (scalar bits or aggregate pointer) */
    int kind;            /* 1 int, 2 string, 3 pointer */
    int live;            /* 0 = tombstone */
    int vowned;          /* 1 = `vslot` is a single owned heap block to free */
} __sic_dent;

typedef struct __sic_dict {
    int *index;          /* open-addressing slots: -1 empty, -2 deleted, else entry # */
    unsigned long cap;   /* index size, power of two */
    __sic_dent *ents;    /* entries in insertion order */
    unsigned long nents; /* entries used (incl. tombstones) */
    unsigned long ecap;  /* entries capacity */
    unsigned long live;  /* live entry count */
    unsigned long rc;    /* strong references (owners), freed at 0 */
    unsigned long wrc;   /* weak references (sic.md "Weak"): don't keep it alive */
} __sic_dict;

__attribute__((weak)) unsigned long __sic_dict_hash(int kind, unsigned long a, unsigned long b) {
    unsigned long h = 1469598103934665603UL; /* FNV-1a offset */
    if (kind == 2) {
        const unsigned char *p = (const unsigned char *)a;
        for (unsigned long i = 0; i < b; i++) { h ^= p[i]; h *= 1099511628211UL; }
    } else {
        unsigned long x = a;
        for (int i = 0; i < 8; i++) { h ^= (x & 0xff); h *= 1099511628211UL; x >>= 8; }
    }
    if (h == 0) h = 1;
    return h;
}

__attribute__((weak)) int __sic_dent_eq(const __sic_dent *e, int kind, unsigned long a, unsigned long b) {
    if (e->kind != kind) return 0;
    if (kind == 2) return e->b == b && (b == 0 || memcmp((const void *)e->a, (const void *)a, b) == 0);
    return e->a == a;
}

__attribute__((weak)) __sic_dict *__sic_dict_new(void) {
    __sic_dict *d = (__sic_dict *)malloc(sizeof(__sic_dict));
    d->cap = 8;
    d->index = (int *)malloc(sizeof(int) * d->cap);
    for (unsigned long i = 0; i < d->cap; i++) d->index[i] = -1;
    d->ecap = 8;
    d->ents = (__sic_dent *)malloc(sizeof(__sic_dent) * d->ecap);
    d->nents = 0;
    d->live = 0;
    d->rc = 1;
    d->wrc = 1;   /* the strong owners' one weak reference */
    return d;
}

/* Share the handle: another owner (a binding, a return, a closure capture). */
__attribute__((weak)) void __sic_dict_retain(__sic_dict *d) {
    if (d) __atomic_fetch_add(&d->rc, 1, __ATOMIC_SEQ_CST);
}

/* sic weak references (sic.md §"Weak"): weak counts don't keep the dict alive;
   `upgrade` returns a fresh strong reference if still live, else NULL. */
__attribute__((weak)) void __sic_dict_weak_retain(__sic_dict *d) {
    if (d) __atomic_fetch_add(&d->wrc, 1, __ATOMIC_SEQ_CST);
}
__attribute__((weak)) void __sic_dict_weak_release(__sic_dict *d) {
    if (d && __atomic_sub_fetch(&d->wrc, 1, __ATOMIC_SEQ_CST) == 0) free(d);
}
__attribute__((weak)) __sic_dict *__sic_dict_upgrade(__sic_dict *d) {
    if (!d) return 0;
    unsigned long n = __atomic_load_n(&d->rc, __ATOMIC_SEQ_CST);
    while (n > 0)   /* only while some strong owner keeps it */
        if (__atomic_compare_exchange_n(&d->rc, &n, n + 1, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) return d;
    return 0;
}

/* Probe the index for a key; returns the index slot. On a match, *ent is the entry
   number; otherwise *ent is -1 and the slot is where an insert would go (preferring
   the first tombstone seen). */
__attribute__((weak)) unsigned long __sic_dict_probe(
        __sic_dict *d, unsigned long h, int kind, unsigned long a, unsigned long b, int *ent) {
    unsigned long mask = d->cap - 1;
    unsigned long i = h & mask;
    long first_del = -1;
    for (;;) {
        int slot = d->index[i];
        if (slot == -1) { *ent = -1; return (first_del >= 0) ? (unsigned long)first_del : i; }
        if (slot == -2) { if (first_del < 0) first_del = (long)i; }
        else {
            __sic_dent *e = &d->ents[slot];
            if (e->live && e->hash == h && __sic_dent_eq(e, kind, a, b)) { *ent = slot; return i; }
        }
        i = (i + 1) & mask;
    }
}

__attribute__((weak)) void __sic_dict_grow_index(__sic_dict *d) {
    unsigned long ncap = d->cap * 2;
    int *ni = (int *)malloc(sizeof(int) * ncap);
    for (unsigned long i = 0; i < ncap; i++) ni[i] = -1;
    unsigned long mask = ncap - 1;
    for (unsigned long e = 0; e < d->nents; e++) {
        if (!d->ents[e].live) continue;
        unsigned long i = d->ents[e].hash & mask;
        while (ni[i] != -1) i = (i + 1) & mask;
        ni[i] = (int)e;
    }
    free(d->index);
    d->index = ni;
    d->cap = ncap;
}

__attribute__((weak)) void __sic_dict_set(
        __sic_dict *d, int kind, unsigned long a, unsigned long b,
        unsigned long vty, unsigned long vslot, int vowned) {
    unsigned long h = __sic_dict_hash(kind, a, b);
    int ent;
    unsigned long slot = __sic_dict_probe(d, h, kind, a, b, &ent);
    if (ent >= 0) {
        __sic_box_free(d->ents[ent].vslot, d->ents[ent].vowned, d->ents[ent].vty); /* reclaim old */
        d->ents[ent].vty = vty; d->ents[ent].vslot = vslot; d->ents[ent].vowned = vowned;
        return;
    }
    /* Grow the index if it is getting full (load factor 2/3), then re-probe. */
    if ((d->live + 1) * 3 >= d->cap * 2) {
        __sic_dict_grow_index(d);
        slot = __sic_dict_probe(d, h, kind, a, b, &ent);
    }
    if (d->nents >= d->ecap) {
        d->ecap *= 2;
        d->ents = (__sic_dent *)realloc(d->ents, sizeof(__sic_dent) * d->ecap);
    }
    unsigned long ka = a;
    if (kind == 2) { /* own a copy of the key bytes */
        unsigned char *p = (unsigned char *)malloc(b ? b : 1);
        if (b) memcpy(p, (const void *)a, b);
        ka = (unsigned long)p;
    }
    unsigned long e = d->nents++;
    d->ents[e].hash = h; d->ents[e].kind = kind; d->ents[e].a = ka;
    d->ents[e].b = b; d->ents[e].vty = vty; d->ents[e].vslot = vslot;
    d->ents[e].vowned = vowned; d->ents[e].live = 1;
    d->index[slot] = (int)e;
    d->live++;
}

__attribute__((weak)) int __sic_dict_get(
        __sic_dict *d, int kind, unsigned long a, unsigned long b,
        unsigned long *out_ty, unsigned long *out_slot) {
    if (!d) { *out_ty = 0; *out_slot = 0; return 0; }   /* a null (empty) va_dict */
    unsigned long h = __sic_dict_hash(kind, a, b);
    int ent;
    __sic_dict_probe(d, h, kind, a, b, &ent);
    if (ent < 0) { *out_ty = 0; *out_slot = 0; return 0; }
    *out_ty = d->ents[ent].vty;
    *out_slot = d->ents[ent].vslot;
    return 1;
}

__attribute__((weak)) int __sic_dict_del(__sic_dict *d, int kind, unsigned long a, unsigned long b) {
    if (!d) return 0;
    unsigned long h = __sic_dict_hash(kind, a, b);
    int ent;
    unsigned long slot = __sic_dict_probe(d, h, kind, a, b, &ent);
    if (ent < 0) return 0;
    if (d->ents[ent].kind == 2) free((void *)d->ents[ent].a);   /* string key bytes */
    __sic_box_free(d->ents[ent].vslot, d->ents[ent].vowned, d->ents[ent].vty);    /* owned value */
    d->ents[ent].live = 0;
    d->index[slot] = -2;
    d->live--;
    return 1;
}

__attribute__((weak)) unsigned long __sic_dict_len(__sic_dict *d) { return d ? d->live : 0; }

/* Release one strong reference; at zero free the owned keys/values and arrays.
   The handle struct is kept while weak references remain, freed by the last weak
   release. */
__attribute__((weak)) void __sic_dict_free(__sic_dict *d) {
    if (!d || __atomic_load_n(&d->rc, __ATOMIC_SEQ_CST) == 0 || __atomic_sub_fetch(&d->rc, 1, __ATOMIC_SEQ_CST) != 0) return;
    for (unsigned long e = 0; e < d->nents; e++) {
        if (!d->ents[e].live) continue;
        if (d->ents[e].kind == 2) free((void *)d->ents[e].a);   /* string key bytes */
        __sic_box_free(d->ents[e].vslot, d->ents[e].vowned, d->ents[e].vty);    /* owned value */
    }
    free(d->ents);
    free(d->index);
    d->ents = 0; d->index = 0; d->nents = 0; d->live = 0; d->cap = 0;
    if (__atomic_sub_fetch(&d->wrc, 1, __ATOMIC_SEQ_CST) == 0) free(d);
}

/* ── Enumeration → `list` (sic.md §"Iterators", `.keys`/`.values`) ────────────
   These build a `list` handle from a dict's live entries in insertion order,
   reusing the list runtime (prepended alongside dict). A list holds its
   elements themselves (`esize` bytes each), so a value is taken out of its box:
   `values` borrows them (the dict keeps ownership); scalar keys are copied;
   string keys are rebuilt as OWNED sic strings so the list can outlive the
   dict's own key bytes. */
struct __sic_list;
struct __sic_elem_tinfo;
extern struct __sic_list *__sic_vec_new(unsigned long, const struct __sic_elem_tinfo *);
extern void *__sic_vec_append(struct __sic_list *);
extern void __sic_vec_borrow(struct __sic_list *);

/* Build a refcounted OWNED sic `string` block from raw bytes, matching the
   frontend's `emit_dict_owned_string` layout: [ rc cell (1 word) | {data,size,rc}
   descriptor (3 words) | bytes | NUL ]. The rc cell sits at the block base, so the
   descriptor's rc field == the block base and one __sic_box_free (vowned 2)
   reclaims the whole thing. Returns the DESCRIPTOR pointer. 64-bit word = 8. */
__attribute__((weak)) void *__sic_str_owned(const char *src, unsigned long n) {
    unsigned long hdr = 24, ps = 8;             /* descriptor size, pointer size */
    char *block = (char *)malloc(n + hdr + ps + 1);
    *(unsigned long *)block = 1;                 /* rc cell at the block base */
    char *desc = block + ps;
    char *bytes = block + ps + hdr;
    if (n) memcpy(bytes, src, n);
    bytes[n] = 0;
    void **dsc = (void **)desc;
    dsc[0] = bytes;                             /* data */
    ((unsigned long *)desc)[1] = n;             /* size */
    dsc[2] = block;                             /* rc = block base */
    return desc;
}

/* The values, borrowed, as a list of `esize`-byte elements: `how` says where a
   value is in its box — 0 the slot word itself, 1 at the address in the slot (a
   string, a struct), 2 an `any` (its type and value word, an aggregate of up to
   24 bytes copied into the words as an `any` holds it). */
__attribute__((weak)) void *__sic_dict_values(__sic_dict *d, unsigned long esize, int how, const struct __sic_elem_tinfo *ti) {
    struct __sic_list *l = __sic_vec_new(esize, ti);
    __sic_vec_borrow(l);
    if (d) for (unsigned long e = 0; e < d->nents; e++) {
        if (!d->ents[e].live) continue;
        unsigned long slot = d->ents[e].vslot;
        unsigned char *p = (unsigned char *)__sic_vec_append(l);
        if (how == 1) {
            if (slot) memcpy(p, (const void *)slot, esize);
        } else if (how == 2) {
            /* The type info's `size` and `kind` (u32s at 16 and 20: the list
               runtime, which defines it, comes later in the unit). */
            const unsigned char *vt = (const unsigned char *)d->ents[e].vty;
            ((unsigned long *)p)[0] = (unsigned long)vt;
            ((unsigned long *)p)[1] = slot;
            if (vt && slot) {
                unsigned int size = *(const unsigned int *)(vt + 16), kind = *(const unsigned int *)(vt + 20);
                if ((kind == 9 || kind == 11 || kind == 12 || kind == 13) && size <= 24)
                    memcpy(p + 8, (const void *)slot, size);
            }
        } else {
            memcpy(p, &slot, esize < sizeof slot ? esize : sizeof slot);
        }
    }
    return l;
}

/* The keys of a scalar-keyed dict, copied (`esize` bytes each). */
__attribute__((weak)) void *__sic_dict_keys_scalar(__sic_dict *d, unsigned long esize) {
    struct __sic_list *l = __sic_vec_new(esize, 0);
    if (d) for (unsigned long e = 0; e < d->nents; e++)
        if (d->ents[e].live) {
            unsigned long k = d->ents[e].a;
            memcpy(__sic_vec_append(l), &k, esize < sizeof k ? esize : sizeof k);
        }
    return l;
}

/* The keys of a string-keyed dict, as owned strings; `ti` releases a string. */
__attribute__((weak)) void *__sic_dict_keys_string(__sic_dict *d, const struct __sic_elem_tinfo *ti) {
    struct __sic_list *l = __sic_vec_new(24, ti);
    if (d) for (unsigned long e = 0; e < d->nents; e++)
        if (d->ents[e].live) {
            const unsigned long *desc = (const unsigned long *)__sic_str_owned(
                (const char *)d->ents[e].a, d->ents[e].b);
            memcpy(__sic_vec_append(l), desc, 24);
        }
    return l;
}

/* `clone()` (sic.md §"Copying: clone"): an independent copy — the same index
   and entry order, string keys and every value copied by its type (its own
   type-info, or the value type `ti`). */
__attribute__((weak)) __sic_dict *__sic_dict_clone(__sic_dict *d, const struct __sic_elem_tinfo *ti) {
    if (!d) return __sic_dict_new();
    __sic_dict *r = (__sic_dict *)malloc(sizeof(__sic_dict));
    *r = *d;
    r->rc = 1;
    r->wrc = 1;
    r->index = (int *)malloc(sizeof(int) * d->cap);
    memcpy(r->index, d->index, sizeof(int) * d->cap);
    r->ents = (__sic_dent *)malloc(sizeof(__sic_dent) * d->ecap);
    memcpy(r->ents, d->ents, sizeof(__sic_dent) * d->nents);
    for (unsigned long e = 0; e < d->nents; e++) {
        __sic_dent *x = &r->ents[e];
        if (!x->live) continue;
        if (x->kind == 2) {
            unsigned char *k = (unsigned char *)malloc(x->b ? x->b : 1);
            if (x->b) memcpy(k, (const void *)x->a, x->b);
            x->a = (unsigned long)k;
        }
        x->vslot = __sic_box_clone(x->vslot, x->vowned,
            x->vty ? (const struct __sic_elem_tinfo *)x->vty : ti);
    }
    return r;
}
