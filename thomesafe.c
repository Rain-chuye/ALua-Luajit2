#include <lua.h>
#include <lauxlib.h>
#include <lualib.h>
#include "lobject.h"
#include "lfunc.h"
#include "lmem.h"
#include "lopcodes.h"
#include "lobfuscator.h"
#include "lstate.h"
#include "lvm.h"
#include "ldo.h"
#include "lstring.h"
#include <string.h>
#include <stdlib.h>

#ifndef DECRYPT_INT_VAL
#define LUA_INT_XOR       0xDEADBEEFCAFEBABEULL
#define LUA_INT_ADD       0x123456789ABCDEF0ULL
#define LUA_INT_MUL       3ULL
#define LUA_INT_MUL_INV   0xaaaaaaaaaaaaaaabULL
#define DECRYPT_INT_VAL(i) (((((unsigned long long)(i)) ^ LUA_INT_XOR) - LUA_INT_ADD) * LUA_INT_MUL_INV)
#endif

#define LUA_CONST_XOR 0x8F

typedef struct {
    LClosure *cl;
} VMInstance;

static const char* get_fm(lua_State *L, int kx_idx, int fm_idx) {
    lua_getfield(L, kx_idx, "_fm");
    if (!lua_istable(L, -1)) { lua_pop(L, 1); return NULL; }
    lua_rawgeti(L, -1, fm_idx + 1);
    const char *name = lua_tostring(L, -1);
    lua_pop(L, 2);
    return name;
}

static Proto* table_to_proto(lua_State *L, int bvl_idx, int entry_idx, int kx_idx, unsigned int op_seed) {
    lua_rawgeti(L, bvl_idx, entry_idx);
    int idx = lua_gettop(L);
    if (lua_isnil(L, -1)) { lua_pop(L, 1); return NULL; }

    Proto *f = luaF_newproto(L);
    f->obfuscated = 1;

    const char *f_numparams = get_fm(L, kx_idx, 0);
    const char *f_maxstacksize = get_fm(L, kx_idx, 1);
    const char *f_is_vararg = get_fm(L, kx_idx, 2);
    const char *f_code = get_fm(L, kx_idx, 3);
    const char *f_protos = get_fm(L, kx_idx, 4);
    const char *f_constants = get_fm(L, kx_idx, 5);
    const char *f_scratch_base = get_fm(L, kx_idx, 6);
    const char *f_vcode = get_fm(L, kx_idx, 8);
    const char *f_inst_seed = get_fm(L, kx_idx, 9);
    const char *f_sizeupvalues = get_fm(L, kx_idx, 10);

    if (f_numparams) { lua_getfield(L, idx, f_numparams); f->numparams = (lu_byte)lua_tointeger(L, -1); lua_pop(L, 1); }
    if (f_maxstacksize) { lua_getfield(L, idx, f_maxstacksize); f->maxstacksize = (lu_byte)lua_tointeger(L, -1); lua_pop(L, 1); }
    if (f_inst_seed) { lua_getfield(L, idx, f_inst_seed); f->inst_seed = (unsigned int)lua_tointeger(L, -1); lua_pop(L, 1); }
    if (f_is_vararg) { lua_getfield(L, idx, f_is_vararg); f->is_vararg = (lu_byte)(lua_toboolean(L, -1) ? 1 : 0); lua_pop(L, 1); }
    if (f_scratch_base) { lua_getfield(L, idx, f_scratch_base); f->scratch_base = (int)lua_tointeger(L, -1); lua_pop(L, 1); }

    if (f_code) {
        lua_getfield(L, idx, f_code);
        if (lua_istable(L, -1)) {
            int n = (int)lua_rawlen(L, -1);
            f->sizecode = n / 4;
            f->code = luaM_newvector(L, f->sizecode, Instruction);
            for (int i = 0; i < n; i++) {
                lua_rawgeti(L, -1, i + 1);
                ((unsigned char*)f->code)[i] = (unsigned char)lua_tointeger(L, -1);
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
    }

    if (f_constants) {
        lua_getfield(L, idx, f_constants);
        if (lua_istable(L, -1)) {
            int max_k = -1;
            lua_pushnil(L);
            while (lua_next(L, -2)) {
                if (lua_isinteger(L, -2)) {
                    int k = (int)lua_tointeger(L, -2);
                    if (k > max_k) max_k = k;
                }
                lua_pop(L, 1);
            }
            int n = max_k + 1;
            f->sizek = n;
            f->k = luaM_newvector(L, n, TValue);
            for (int i = 0; i < n; i++) setnilvalue(&f->k[i]);
            for (int i = 0; i < n; i++) {
                lua_rawgeti(L, -1, i);
                if (lua_isinteger(L, -1)) {
                    setivalue(&f->k[i], (lua_Integer)DECRYPT_INT_VAL(lua_tointeger(L, -1)));
                } else if (lua_isnumber(L, -1)) {
                    setfltvalue(&f->k[i], lua_tonumber(L, -1));
                } else if (lua_isstring(L, -1)) {
                    size_t len;
                    const char *s = lua_tolstring(L, -1, &len);
                    char *buf = malloc(len);
                    for (size_t j = 0; j < len; j++) buf[j] = s[j] ^ LUA_CONST_XOR;
                    setsvalue2n(L, &f->k[i], luaS_newlstr(L, buf, len));
                    free(buf);
                } else if (lua_isboolean(L, -1)) {
                    setbvalue(&f->k[i], lua_toboolean(L, -1));
                }
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
    }

    if (f_vcode) {
        lua_getfield(L, idx, f_vcode);
        if (lua_istable(L, -1)) {
            int n = (int)lua_rawlen(L, -1);
            f->sizevcode = n / 4;
            f->vcode = luaM_newvector(L, f->sizevcode, Instruction);
            for (int i = 0; i < n; i++) {
                lua_rawgeti(L, -1, i + 1);
                ((unsigned char*)f->vcode)[i] = (unsigned char)lua_tointeger(L, -1);
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
    }

    if (f_protos) {
        lua_getfield(L, idx, f_protos);
        if (lua_istable(L, -1)) {
            int n = 0;
            lua_pushnil(L);
            while (lua_next(L, -2)) { n++; lua_pop(L, 1); }
            f->sizep = n;
            f->p = luaM_newvector(L, n, Proto*);
            for (int i = 0; i < n; i++) {
                f->p[i] = table_to_proto(L, bvl_idx, entry_idx + i + 1, kx_idx, op_seed);
            }
        }
        lua_pop(L, 1);
    }

    if (f_sizeupvalues) {
        lua_getfield(L, idx, f_sizeupvalues);
        int nup = (int)lua_tointeger(L, -1);
        lua_pop(L, 1);
        f->sizeupvalues = nup;
        if (nup > 0) {
            f->upvalues = luaM_newvector(L, nup, Upvaldesc);
            for (int i = 0; i < nup; i++) {
                f->upvalues[i].name = NULL;
                f->upvalues[i].instack = 1;
                f->upvalues[i].idx = (lu_byte)i;
            }
        }
    }

    f->op_map = luaM_newvector(L, NUM_OPCODES, lu_byte);
    for (int i = 0; i < NUM_OPCODES; i++) f->op_map[i] = (lu_byte)i;
    unsigned int r = op_seed;
    for (int i = NUM_OPCODES - 1; i > 0; i--) {
        r = r * 1103515245 + 12345;
        int j = (int)((r / 65536) % (i + 1));
        lu_byte t = f->op_map[i];
        f->op_map[i] = f->op_map[j];
        f->op_map[j] = t;
    }

    lua_pop(L, 1);
    return f;
}

static int inst_execute(lua_State *L) {
    luaL_checkudata(L, 1, "thomesafe.instance");
    lua_getuservalue(L, 1);
    lua_getfield(L, -1, "cl");
    int narg = lua_gettop(L) - 3;
    lua_insert(L, 2);
    lua_pop(L, 1);

    if (lua_pcall(L, narg, LUA_MULTRET, 0) != LUA_OK) {
        return lua_error(L);
    }
    return lua_gettop(L) - 1;
}

static int thomesafe_create(lua_State *L) {
    luaL_checktype(L, 1, LUA_TTABLE);
    luaL_checktype(L, 2, LUA_TTABLE);

    lua_getfield(L, 2, "_cs");
    unsigned int op_seed = (unsigned int)lua_tointeger(L, -1);
    lua_pop(L, 1);

    Proto *p = table_to_proto(L, 1, 1, 2, op_seed);
    if (!p) return luaL_error(L, "Failed to load prototype");

    LClosure *cl = luaF_newLclosure(L, p->sizeupvalues);
    cl->p = p;
    for (int i = 0; i < p->sizeupvalues; i++) {
        cl->upvals[i] = luaF_newupval(L);
        if (i == 0) {
            lua_pushglobaltable(L);
            setobj(L, cl->upvals[i]->v, L->top - 1);
            lua_pop(L, 1);
        } else setnilvalue(cl->upvals[i]->v);
    }

    VMInstance *inst = (VMInstance *)lua_newuserdata(L, sizeof(VMInstance));
    inst->cl = cl;
    if (luaL_newmetatable(L, "thomesafe.instance")) {
        lua_pushvalue(L, -1);
        lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, inst_execute);
        lua_setfield(L, -2, "execute");
    }
    lua_setmetatable(L, -2);

    lua_newtable(L);
    setclLvalue(L, L->top, cl);
    luaD_inctop(L);
    lua_setfield(L, -2, "cl");
    lua_setuservalue(L, -2);

    return 1;
}

static const struct luaL_Reg thomesafe_lib[] = {
    {"create", thomesafe_create},
    {NULL, NULL}
};

int luaopen_thomesafe(lua_State *L) {
    luaL_newlib(L, thomesafe_lib);
    return 1;
}
