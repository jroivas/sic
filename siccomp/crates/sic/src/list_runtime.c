extern void *malloc(unsigned long);
extern void *realloc(void *, unsigned long);
extern void free(void *);
extern void *memcpy(void *, const void *, unsigned long);

/* A type-info record (sic.md §"RTTI"): `clone` makes a byte copy of a value
   independent (null when the bytes are the whole value); `share`, `retain`
   and `release` own a copy of the value as the compiler does (`share` before
   copying a counted struct, `retain` the copy, `release` it), null when the
   type owns nothing. */
typedef struct __sic_elem_tinfo {
    const char *name; unsigned long id; unsigned int size; unsigned int kind;
    void (*clone)(void *);
    void (*share)(void *);
    void (*retain)(void *);
    void (*release)(void *);
} __sic_elem_tinfo;

/* Forward references for container-element release (a `list`/`dict`/`set` stored
   inside a container is refcounted). `__sic_dict_free` lives in the dict runtime,
   which is co-prepended whenever a dict is used; the weak reference resolves to 0
   in a list-only program (which never stores a dict, so it is never called). */
struct __sic_list;
void __sic_vec_free(struct __sic_list *);
void __sic_vec_weak_release(struct __sic_list *);
extern __attribute__((weak)) void __sic_dict_free(void *);
/* A `bigint` / `fixed` element is its own copy (the bignum runtime, prepended
   whenever one is used). */
struct __sic_bi;
struct __sic_rat;
extern __attribute__((weak)) void __sic_bi_free(struct __sic_bi *);
extern __attribute__((weak)) struct __sic_bi *__sic_bi_clone(const struct __sic_bi *);
extern __attribute__((weak)) void __sic_rat_free(struct __sic_rat *);
extern __attribute__((weak)) struct __sic_rat *__sic_rat_clone(const struct __sic_rat *);
extern __attribute__((weak)) void __sic_dict_weak_release(void *);

/* Release a tuple stored as a container element (sic.md §"Tuples"): mirrors the
   compiler's `emit_tuple_release` — a 4-word header `[shape | __dtor | count | rc]`
   with the data pointer past it. Decrement rc; at zero run the per-layout element
   destructor (releasing the tuple's own refcounted elements) and free the block. */
__attribute__((weak)) void __sic_tuple_release(void *data) {
    if (!data) return;
    unsigned long *p = (unsigned long *)data;
    unsigned long *rc = p - 1;                 /* rc at data - 1 word */
    if (__atomic_sub_fetch(rc, 1, __ATOMIC_SEQ_CST) != 0) return;
    void (*dtor)(void *) = *(void (**)(void *))(p - 3);  /* __dtor at data - 3 words */
    if (dtor) dtor(data);
    free((void *)(p - 4));                      /* block base = data - 4 words */
}

/* Release one reference to a string block (the frontend's `__sic_str_release`
   does the same): `rc` <= 1 is a non-owning view; otherwise the count is the low
   bits of `*rc`, and its top bit marks a foreign block (`[count | FLAG][finalizer]
   […]`, made by the Rust glue) whose finalizer — not `free` — releases it. */
__attribute__((weak)) void __sic_str_rc_release(unsigned long *rc) {
    if ((unsigned long)rc <= 1) return;
    const unsigned long flag = 1UL << (sizeof(unsigned long) * 8 - 1);
    unsigned long n = __atomic_sub_fetch(rc, 1, __ATOMIC_SEQ_CST);
    if ((n & ~flag) != 0) return;
    if (n & flag) ((void (*)(void *))rc[1])((void *)rc);
    else free((void *)rc);
}

/* Reclaim a container element's owned value by its `vowned` kind (shared by the
   list and dict runtimes; sic.md §"Dict"/§"List"):
     1 = a plain owned heap block (a deep-copied struct) — raw free;
     2 = a refcounted `string` block — `vslot` is the descriptor and its rc field
         (word 2) is the block base, so decrement the rc and free only at 0 (a
         reader that copied the descriptor and retained keeps it alive);
     3/4 = a nested list / dict handle, 5/6 = a weak one, 7 = a tuple;
     8 = a deep-copied managed struct: its destructor runs before the free;
     9 = a `bigint`, 10 = a `fixed`: the element's own copy;
     12 = a value an `any` held, as its type info owns it (`vty`): a word (a
          handle, a number) released through it.
   A borrowed value (vowned 0) is left alone. */
__attribute__((weak)) void __sic_box_free(unsigned long vslot, int vowned, unsigned long vty) {
    if (vowned == 1) {
        free((void *)vslot);
    } else if (vowned == 2) {
        unsigned long *desc = (unsigned long *)vslot;
        __sic_str_rc_release((unsigned long *)desc[2]);
    } else if (vowned == 3) {
        /* a nested `list`/`set-of-list` handle — release one reference */
        __sic_vec_free((struct __sic_list *)vslot);
    } else if (vowned == 4) {
        /* a nested `dict`/`set` handle — release one reference */
        if (__sic_dict_free) __sic_dict_free((void *)vslot);
    } else if (vowned == 5) {
        /* a weak `list` element (`list<weak<list>>`) — drop the weak count only */
        __sic_vec_weak_release((struct __sic_list *)vslot);
    } else if (vowned == 6) {
        /* a weak `dict`/`set` element — drop the weak count only */
        if (__sic_dict_weak_release) __sic_dict_weak_release((void *)vslot);
    } else if (vowned == 7) {
        /* a `tuple` element — release one reference (runs its element dtor at 0) */
        __sic_tuple_release((void *)vslot);
    } else if (vowned == 8) {
        /* a deep-copied MANAGED struct (one with a destructor): the block is
           [dtor | pad | data…] with `vslot` = data; destroy, then free the block */
        void **hdr = (void **)vslot - 2;
        void (*dtor)(void *) = (void (*)(void *))hdr[0];
        if (dtor) dtor((void *)vslot);
        free(hdr);
    } else if (vowned == 9) {
        if (__sic_bi_free) __sic_bi_free((struct __sic_bi *)vslot);
    } else if (vowned == 10) {
        if (__sic_rat_free) __sic_rat_free((struct __sic_rat *)vslot);
    } else if (vowned == 12) {
        const __sic_elem_tinfo *ti = (const __sic_elem_tinfo *)vty;
        if (ti && ti->release) ti->release(&vslot);
    }
}

/* A container element from an `any` value (`l.add(a)`, `d[k] = a` with `a`
   an `any`): the element's type is the value's, and the element owns its own
   copy — an aggregate in a block of its own, freed through its type's
   `release` (vowned 8), anything else a word retained through its type
   (vowned 12), or nothing to own (0). `a` is `{ ty; value[24] }`, holding an
   aggregate of up to 24 bytes in its words, a bigger one by address. */
__attribute__((weak)) void __sic_any_to_elem(const unsigned long *a, unsigned long *oslot, int *oowned) {
    const __sic_elem_tinfo *ti = (const __sic_elem_tinfo *)a[0];
    *oslot = a[1];
    *oowned = 0;
    if (!ti) return;
    unsigned int k = ti->kind;
    if (k == 9 || k == 11 || k == 12 || k == 13) {
        const void *src = ti->size <= 24 ? (const void *)&a[1] : (const void *)a[1];
        void **hdr = (void **)malloc(2 * sizeof(void *) + (ti->size ? ti->size : 1));
        hdr[0] = (void *)ti->release;
        hdr[1] = 0;
        memcpy(hdr + 2, src, ti->size);
        if (ti->retain) ti->retain(hdr + 2);
        *oslot = (unsigned long)(hdr + 2);
        *oowned = 8;
        return;
    }
    if (ti->retain) {
        ti->retain(oslot);
        *oowned = 12;
    }
}

/* A list (sic.md §"List"): its elements back to back, each `esize` bytes and
   stored as a local of the element type is, so the compiler reads and writes
   them in place. `ti` is the element type's info: how a list releases, clones
   and retains its elements (null for a type that owns nothing). `rc` counts
   the owners (the handle is shared by retain, freed by the last `free`), `wrc`
   the weak references (sic.md §"Weak") plus one for all the owners. A list with
   BORROWED in `flags` (dict's `.values`) owns no element. The compiler reads
   `data` and `len` at their offsets, 0 and 8: keep them first. */
enum { __SIC_VEC_BORROWED = 1 };   /* (the runtime is added after preprocessing: no #define) */
typedef struct __sic_list {
    unsigned char *data;
    unsigned long len;
    unsigned long cap;
    unsigned long esize;
    const __sic_elem_tinfo *ti;
    unsigned long rc;
    unsigned long wrc;
    unsigned long flags;
} __sic_list;

extern void *memset(void *, int, unsigned long);
extern int dprintf(int fd, const char *fmt, ...);
extern void abort(void);

__attribute__((weak)) __sic_list *__sic_vec_new(unsigned long esize, const __sic_elem_tinfo *ti) {
    __sic_list *l = (__sic_list *)malloc(sizeof(__sic_list));
    l->data = 0;
    l->len = 0;
    l->cap = 0;
    l->esize = esize ? esize : 1;
    l->ti = ti;
    l->rc = 1;
    l->wrc = 1;   /* the strong owners' one weak reference */
    l->flags = 0;
    return l;
}

/* Room for `n` elements in all. */
__attribute__((weak)) void __sic_vec_reserve(__sic_list *l, unsigned long n) {
    if (!l || n <= l->cap) return;
    unsigned long cap = l->cap < 8 ? 8 : l->cap;
    while (cap < n) cap *= 2;
    l->data = (unsigned char *)realloc(l->data, cap * l->esize);
    l->cap = cap;
}

/* A new last element, zeroed (no value yet: the compiler stores one): its address. */
__attribute__((weak)) void *__sic_vec_append(__sic_list *l) {
    if (l->len == l->cap) __sic_vec_reserve(l, l->len + 1);
    unsigned char *e = l->data + l->len * l->esize;
    memset(e, 0, l->esize);
    l->len++;
    return e;
}

/* The list owns none of its elements (dict's `.values`, which borrows). */
__attribute__((weak)) void __sic_vec_borrow(__sic_list *l) { l->flags |= __SIC_VEC_BORROWED; }

/* An index out of range (sic.md §"List"): the bounds exception arrays raise. */
__attribute__((weak)) void __sic_vec_out_of_range(unsigned long i, unsigned long len) {
    dprintf(2, "list index %lu out of range (length %lu)\n", i, len);
    abort();
}

/* The address of element `i`; out of range is an error. (The compiler inlines
   this; the Rust bindings and the runtime call it.) */
__attribute__((weak)) void *__sic_vec_at(__sic_list *l, unsigned long i) {
    unsigned long len = l ? l->len : 0;
    if (i >= len) __sic_vec_out_of_range(i, len);
    return l->data + i * l->esize;
}

/* A range-`for` over a list that changed length inside the loop. */
__attribute__((weak)) void __sic_vec_changed(void) {
    dprintf(2, "list changed during iteration\n");
    abort();
}

__attribute__((weak)) unsigned long __sic_vec_len(__sic_list *l) { return l ? l->len : 0; }

/* Share the handle: another owner (a binding, a return, a closure capture). */
__attribute__((weak)) void __sic_vec_retain(__sic_list *l) {
    if (l) __atomic_fetch_add(&l->rc, 1, __ATOMIC_SEQ_CST);
}

/* sic weak references (sic.md §"Weak"): a weak ref does not keep the list alive.
   `weak_retain`/`weak_release` count weak owners; `upgrade` returns the handle
   with a fresh STRONG reference if it is still live, else NULL — so a weak ref
   detects a freed container and breaks reference cycles. */
__attribute__((weak)) void __sic_vec_weak_retain(__sic_list *l) {
    if (l) __atomic_fetch_add(&l->wrc, 1, __ATOMIC_SEQ_CST);
}
__attribute__((weak)) void __sic_vec_weak_release(__sic_list *l) {
    if (l && __atomic_sub_fetch(&l->wrc, 1, __ATOMIC_SEQ_CST) == 0) free(l);   /* contents already freed at rc==0 */
}
__attribute__((weak)) __sic_list *__sic_vec_upgrade(__sic_list *l) {
    if (!l) return 0;
    unsigned long n = __atomic_load_n(&l->rc, __ATOMIC_SEQ_CST);
    while (n > 0)   /* only while some strong owner keeps it */
        if (__atomic_compare_exchange_n(&l->rc, &n, n + 1, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) return l;
    return 0;
}

/* A `list<weak<…>>`'s element type info: an element is a weak handle, its
   copies weak references (a list's or a dict's). */
extern __attribute__((weak)) void __sic_dict_weak_retain(void *);
/* (A pointer made from an integer is raw: no bounds check on a block that is
   not `new`'s.) */
static void *__sic_word_at(void *p) { return *(void **)(unsigned long)p; }
static void __sic_weak_vec_retain(void *p) { __sic_vec_weak_retain((__sic_list *)__sic_word_at(p)); }
static void __sic_weak_vec_release(void *p) { __sic_vec_weak_release((__sic_list *)__sic_word_at(p)); }
static void __sic_weak_dict_retain(void *p) { if (__sic_dict_weak_retain) __sic_dict_weak_retain(__sic_word_at(p)); }
static void __sic_weak_dict_release(void *p) { if (__sic_dict_weak_release) __sic_dict_weak_release(__sic_word_at(p)); }
static const __sic_elem_tinfo __sic_weak_vec_info = { "weak", 0, sizeof(void *), 0, 0, 0, __sic_weak_vec_retain, __sic_weak_vec_release };
static const __sic_elem_tinfo __sic_weak_dict_info = { "weak", 0, sizeof(void *), 0, 0, 0, __sic_weak_dict_retain, __sic_weak_dict_release };
__attribute__((weak)) const __sic_elem_tinfo *__sic_vec_weak_info(int is_dict) {
    return is_dict ? &__sic_weak_dict_info : &__sic_weak_vec_info;
}

/* Release the element at `e`, by the element type. */
static void __sic_vec_release_at(__sic_list *l, unsigned char *e) {
    if (l->ti && l->ti->release && !(l->flags & __SIC_VEC_BORROWED)) l->ti->release(e);
}

/* Drop the last element, if any (the second half of `l.pop()`). */
__attribute__((weak)) void __sic_vec_drop_last(__sic_list *l) {
    if (!l || l->len == 0) return;
    l->len--;
    __sic_vec_release_at(l, l->data + l->len * l->esize);
}

/* Remove the last element, moved out: its bytes have a new owner. */
__attribute__((weak)) void __sic_vec_take_last(__sic_list *l) {
    if (l && l->len > 0) l->len--;
}

/* `.keys` (sic.md §"Iterators"): a fresh list of the indices 0..len-1. */
__attribute__((weak)) __sic_list *__sic_vec_keys(__sic_list *l) {
    __sic_list *r = __sic_vec_new(sizeof(unsigned long), 0);
    unsigned long n = l ? l->len : 0;
    __sic_vec_reserve(r, n);
    unsigned long *k = (unsigned long *)(unsigned long)r->data;
    for (unsigned long i = 0; i < n; i++) k[i] = i;
    r->len = n;
    return r;
}

/* Release one strong reference; at zero release the elements and free them.
   The handle struct itself is kept while weak references remain (so they can see
   it is dead), and freed by the last weak release. */
__attribute__((weak)) void __sic_vec_free(__sic_list *l) {
    if (!l || __atomic_load_n(&l->rc, __ATOMIC_SEQ_CST) == 0 || __atomic_sub_fetch(&l->rc, 1, __ATOMIC_SEQ_CST) != 0) return;
    for (unsigned long i = 0; i < l->len; i++)
        __sic_vec_release_at(l, l->data + i * l->esize);
    free(l->data);
    l->data = 0; l->len = 0; l->cap = 0;
    if (__atomic_sub_fetch(&l->wrc, 1, __ATOMIC_SEQ_CST) == 0) free(l);
}

/* ── `clone()` (sic.md §"Copying: clone") ──────────────────────────────────────
   An independent copy of a container: every element is copied by its type, so
   nothing is shared with the original. The type comes from the element's own
   type-info (`vty`, an `any` element) or else the container's element type
   `ti`, which the compiler passes (`__sic_elem_tinfo`, at the top). */
struct __sic_dict;
extern __attribute__((weak)) struct __sic_dict *__sic_dict_clone(struct __sic_dict *, const __sic_elem_tinfo *);
struct __sic_list *__sic_vec_clone(struct __sic_list *l, const __sic_elem_tinfo *ti);
extern __attribute__((weak)) void __sic_vec_weak_retain(struct __sic_list *);
extern int dprintf(int fd, const char *fmt, ...);
extern void abort(void);

/* A type the runtime cannot copy reached a container clone. */
__attribute__((weak)) void __sic_cannot_clone(const char *what) {
    dprintf(2, "cannot clone %s\n", what);
    abort();
}

/* An owned string box `[rc | {data, size, rc} | bytes | NUL]`; `vslot` is the
   descriptor. */
__attribute__((weak)) unsigned long __sic_str_box_clone(unsigned long vslot) {
    unsigned long *desc = (unsigned long *)vslot;
    unsigned long size = desc[1];
    unsigned long *block = (unsigned long *)malloc(sizeof(unsigned long) * 4 + size + 1);
    unsigned char *bytes = (unsigned char *)(block + 4);
    if (size) memcpy(bytes, (const void *)desc[0], size);
    bytes[size] = 0;
    block[0] = 1;
    block[1] = (unsigned long)bytes;
    block[2] = size;
    block[3] = (unsigned long)block;
    return (unsigned long)(block + 1);
}

/* A copy of one element box, by its `vowned` kind and its type `ti`. */
__attribute__((weak)) unsigned long __sic_box_clone(unsigned long vslot, int vowned, const __sic_elem_tinfo *ti) {
    if (vowned == 2) return __sic_str_box_clone(vslot);
    if (vowned == 5) { __sic_vec_weak_retain((struct __sic_list *)vslot); return vslot; }
    if (vowned == 12) { if (ti && ti->retain) ti->retain(&vslot); return vslot; }
    if (vowned == 9 && __sic_bi_clone) return (unsigned long)__sic_bi_clone((const struct __sic_bi *)vslot);
    if (vowned == 10 && __sic_rat_clone) return (unsigned long)__sic_rat_clone((const struct __sic_rat *)vslot);
    if (vowned == 6) { __sic_dict_weak_retain((void *)vslot); return vslot; }
    if (vowned == 1 || vowned == 8) {
        /* a struct in its own block (8: after a `[dtor | pad]` header) */
        if (!ti) __sic_cannot_clone("a container element of unknown type");
        unsigned long hdr = vowned == 8 ? 2 * sizeof(unsigned long) : 0;
        char *n = (char *)malloc(hdr + (ti->size ? ti->size : 1));
        memcpy(n, (const char *)vslot - hdr, hdr + ti->size);
        if (ti->clone) ti->clone(n + hdr);
        return (unsigned long)(n + hdr);
    }
    if (vowned == 3 || vowned == 4 || vowned == 7) {
        /* a nested container or a tuple: its handle, copied by its type */
        if (ti && ti->clone) { ti->clone(&vslot); return vslot; }
        if (vowned == 3) return (unsigned long)__sic_vec_clone((struct __sic_list *)vslot, 0);
        if (vowned == 4) return (unsigned long)__sic_dict_clone((struct __sic_dict *)vslot, 0);
        __sic_cannot_clone("a tuple of unknown type");
    }
    return vslot;   /* 0: a scalar or a borrowed value */
}

/* An independent copy: the elements' bytes, each then copied by the element
   type (its `clone`, else a shared copy through `retain`). `ti` is the
   compiler's element type info, for a list made without one. */
__attribute__((weak)) __sic_list *__sic_vec_clone(__sic_list *l, const __sic_elem_tinfo *ti) {
    if (!l) return __sic_vec_new(ti ? ti->size : 8, ti);
    const __sic_elem_tinfo *t = l->ti ? l->ti : ti;
    __sic_list *r = __sic_vec_new(l->esize, t);
    __sic_vec_reserve(r, l->len);
    if (l->len) memcpy(r->data, l->data, l->len * l->esize);
    r->len = l->len;
    if (t)   /* the copy owns its elements, a borrowed list's too */
        for (unsigned long i = 0; i < r->len; i++) {
            unsigned char *e = r->data + i * r->esize;
            if (t->clone) t->clone(e);
            else if (t->retain) t->retain(e);
        }
    return r;
}

/* `l.pop()`, instantiated with the list's element type: an ordinary copy of the last
   element and an ordinary return, so every element type owns what it should. An
   empty list's last element is out of range. */
T __sic_vec_pop<T>(list<T> *l) {
    T v = (*l)[l.length - 1];
    __sic_vec_drop_last((__sic_list *)*l);
    return v;
}

/* A `string` element's type info, for lists made outside the compiler (the Rust
   bindings' `SicList<SicString>`): the element is the 24-byte descriptor
   `{data, size, rc}`, `rc` its block's count (a view's is 0 or 1). */
/* (The runtime is SIC: a pointer made from an integer is raw, read without a
   bounds check, as these are not `new` blocks.) */
static void __sic_vec_str_release(void *p) {
    const unsigned long *d = (const unsigned long *)(unsigned long)p;
    __sic_str_rc_release((unsigned long *)d[2]);
}
static void __sic_vec_str_retain(void *p) {
    const unsigned long *d = (const unsigned long *)(unsigned long)p;
    unsigned long *rc = (unsigned long *)d[2];
    if ((unsigned long)rc > 1) __atomic_fetch_add(rc, 1, __ATOMIC_SEQ_CST);
}
static void __sic_vec_str_clone(void *p) {
    unsigned long desc = __sic_str_box_clone((unsigned long)p);
    memcpy(p, (const void *)desc, 3 * sizeof(unsigned long));
}
static const __sic_elem_tinfo __sic_vec_string_tinfo = {
    "string", 0, 3 * sizeof(unsigned long), 0,
    __sic_vec_str_clone, 0, __sic_vec_str_retain, __sic_vec_str_release
};
__attribute__((weak)) const __sic_elem_tinfo *__sic_vec_string_info(void) { return &__sic_vec_string_tinfo; }
