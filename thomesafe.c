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
#define ENCRYPT_INT_VAL(i) (((((unsigned long long)(i)) * LUA_INT_MUL) + LUA_INT_ADD) ^ LUA_INT_XOR)
#endif

#define LUA_CONST_XOR 0x8F

typedef struct {
    LClosure *cl;
} VMInstance;

static const char* FM[] = {
    "_xfo", "_lqvk", "_ydgux", "_fat", "_nvkv", "_nogus", "_uuzmb", "_ucobr",
    "_udcv", "_wmzzh", "_qerul", "_kqso", "_xafh", "_qqzyi", "_dcweb"
};

static const char* get_fm(lua_State *L, int kx_idx, int fm_idx) {
    lua_getfield(L, kx_idx, "_fm");
    if (!lua_istable(L, -1)) { lua_pop(L, 1); return NULL; }
    lua_rawgeti(L, -1, fm_idx + 1);
    const char *name = lua_tostring(L, -1);
    lua_pop(L, 2);
    return name;
}

static void serialize_proto(lua_State *L, Proto *f, int bvl_idx, int *entry_count) {
    int my_idx = ++(*entry_count);
    lua_newtable(L);
    int t_idx = lua_gettop(L);

    lua_pushinteger(L, f->numparams); lua_setfield(L, t_idx, FM[0]);
    lua_pushinteger(L, f->maxstacksize); lua_setfield(L, t_idx, FM[1]);
    lua_pushboolean(L, f->is_vararg); lua_setfield(L, t_idx, FM[2]);
    lua_pushinteger(L, f->scratch_base); lua_setfield(L, t_idx, FM[6]);
    lua_pushinteger(L, f->inst_seed); lua_setfield(L, t_idx, FM[9]);
    lua_pushinteger(L, f->sizeupvalues); lua_setfield(L, t_idx, FM[10]);

    lua_newtable(L);
    for (int i = 0; i < f->sizecode * 4; i++) {
        lua_pushinteger(L, ((unsigned char*)f->code)[i]);
        lua_rawseti(L, -2, i + 1);
    }
    lua_setfield(L, t_idx, FM[3]);

    lua_newtable(L);
    for (int i = 0; i < f->sizek; i++) {
        TValue *o = &f->k[i];
        if (ttisinteger(o)) {
            lua_pushinteger(L, (lua_Integer)ENCRYPT_INT_VAL(ivalue(o)));
        } else if (ttisfloat(o)) {
            lua_pushnumber(L, fltvalue(o));
        } else if (ttisstring(o)) {
            size_t len = vvalue(o)->ts.len;
            const char *s = getstr(tsvalue(o));
            char *buf = malloc(len);
            for (size_t j = 0; j < len; j++) buf[j] = s[j] ^ LUA_CONST_XOR;
            lua_pushlstring(L, buf, len);
            free(buf);
        } else if (ttisboolean(o)) {
            lua_pushboolean(L, bvalue(o));
        } else lua_pushnil(L);
        lua_rawseti(L, -2, i);
    }
    lua_setfield(L, t_idx, FM[5]);

    lua_newtable(L);
    if (f->vcode) {
        for (int i = 0; i < f->sizevcode * 4; i++) {
            lua_pushinteger(L, ((unsigned char*)f->vcode)[i]);
            lua_rawseti(L, -2, i + 1);
        }
    }
    lua_setfield(L, t_idx, FM[8]);

    lua_newtable(L);
    for (int i = 0; i < f->sizep; i++) {
        serialize_proto(L, f->p[i], bvl_idx, entry_count);
        lua_newtable(L);
        lua_pushinteger(L, f->p[i]->inst_seed); lua_rawseti(L, -2, 1);
        lua_pushboolean(L, 0); lua_rawseti(L, -2, 2);
        lua_pushinteger(L, 0); lua_rawseti(L, -2, 3);
        lua_rawseti(L, -2, i);
    }
    lua_setfield(L, t_idx, FM[4]);

    lua_rawseti(L, bvl_idx, my_idx);
}

static int thomesafe_protect(lua_State *L) {
    luaL_checktype(L, 1, LUA_TFUNCTION);
    LClosure *cl = (LClosure*)lua_topointer(L, 1);
    if (cl->c.tt != LUA_TLCL) return luaL_error(L, "Only Lua functions can be protected");
    Proto *p = cl->p;
    obfuscate_proto(L, p, 1);
    lua_newtable(L);
    int bvl_idx = lua_gettop(L);
    int entry_count = 0;
    serialize_proto(L, p, bvl_idx, &entry_count);
    lua_newtable(L);
    int kx_idx = lua_gettop(L);
    lua_pushinteger(L, 1); lua_setfield(L, kx_idx, "fr2");
    lua_pushinteger(L, 834685494); lua_setfield(L, kx_idx, "_cs");
    lua_newtable(L);
    lua_pushinteger(L, 735852638); lua_rawseti(L, -2, 1);
    lua_setfield(L, kx_idx, "kp");
    lua_newtable(L);
    for (int i = 0; i < 15; i++) { lua_pushstring(L, FM[i]); lua_rawseti(L, -2, i + 1); }
    lua_setfield(L, kx_idx, "_fm");
    return 2;
}

static Proto* table_to_proto(lua_State *L, int bvl_idx, int entry_idx, int kx_idx, unsigned int op_seed) {
    lua_rawgeti(L, bvl_idx, entry_idx);
    int idx = lua_gettop(L);
    if (lua_isnil(L, -1)) { lua_pop(L, 1); return NULL; }
    Proto *f = luaF_newproto(L);
    f->obfuscated = 1;
    const char *fn[11];
    for (int i = 0; i <= 10; i++) fn[i] = get_fm(L, kx_idx, i);
    if (fn[0]) { lua_getfield(L, idx, fn[0]); f->numparams = (lu_byte)lua_tointeger(L, -1); lua_pop(L, 1); }
    if (fn[1]) { lua_getfield(L, idx, fn[1]); f->maxstacksize = (lu_byte)lua_tointeger(L, -1); lua_pop(L, 1); }
    if (fn[9]) { lua_getfield(L, idx, fn[9]); f->inst_seed = (unsigned int)lua_tointeger(L, -1); lua_pop(L, 1); }
    if (fn[2]) { lua_getfield(L, idx, fn[2]); f->is_vararg = (lu_byte)(lua_toboolean(L, -1) ? 1 : 0); lua_pop(L, 1); }
    if (fn[6]) { lua_getfield(L, idx, fn[6]); f->scratch_base = (int)lua_tointeger(L, -1); lua_pop(L, 1); }
    if (fn[3]) {
        lua_getfield(L, idx, fn[3]);
        if (lua_istable(L, -1)) {
            int n = (int)lua_rawlen(L, -1); f->sizecode = n / 4;
            f->code = luaM_newvector(L, f->sizecode, Instruction);
            for (int i = 0; i < n; i++) { lua_rawgeti(L, -1, i + 1); ((unsigned char*)f->code)[i] = (unsigned char)lua_tointeger(L, -1); lua_pop(L, 1); }
        }
        lua_pop(L, 1);
    }
    if (fn[5]) {
        lua_getfield(L, idx, fn[5]);
        if (lua_istable(L, -1)) {
            int max_k = -1; lua_pushnil(L);
            while (lua_next(L, -2)) { if (lua_isinteger(L, -2)) { int k = (int)lua_tointeger(L, -2); if (k > max_k) max_k = k; } lua_pop(L, 1); }
            int n = max_k + 1; f->sizek = n; f->k = luaM_newvector(L, n, TValue);
            for (int i = 0; i < n; i++) {
                lua_rawgeti(L, -1, i);
                if (lua_isinteger(L, -1)) setivalue(&f->k[i], (lua_Integer)DECRYPT_INT_VAL(lua_tointeger(L, -1)));
                else if (lua_isnumber(L, -1)) setfltvalue(&f->k[i], lua_tonumber(L, -1));
                else if (lua_isstring(L, -1)) { size_t len; const char *s = lua_tolstring(L, -1, &len); char *buf = malloc(len); for (size_t j = 0; j < len; j++) buf[j] = s[j] ^ LUA_CONST_XOR; setsvalue2n(L, &f->k[i], luaS_newlstr(L, buf, len)); free(buf); }
                else if (lua_isboolean(L, -1)) setbvalue(&f->k[i], lua_toboolean(L, -1));
                else setnilvalue(&f->k[i]);
                lua_pop(L, 1);
            }
        }
        lua_pop(L, 1);
    }
    if (fn[8]) {
        lua_getfield(L, idx, fn[8]);
        if (lua_istable(L, -1)) {
            int n = (int)lua_rawlen(L, -1); f->sizevcode = n / 4;
            f->vcode = luaM_newvector(L, f->sizevcode, Instruction);
            for (int i = 0; i < n; i++) { lua_rawgeti(L, -1, i + 1); ((unsigned char*)f->vcode)[i] = (unsigned char)lua_tointeger(L, -1); lua_pop(L, 1); }
        }
        lua_pop(L, 1);
    }
    if (fn[4]) {
        lua_getfield(L, idx, fn[4]);
        if (lua_istable(L, -1)) {
            int n = 0; lua_pushnil(L); while (lua_next(L, -2)) { n++; lua_pop(L, 1); }
            f->sizep = n; f->p = luaM_newvector(L, n, Proto*);
            for (int i = 0; i < n; i++) f->p[i] = table_to_proto(L, bvl_idx, entry_idx + i + 1, kx_idx, op_seed);
        }
        lua_pop(L, 1);
    }
    if (fn[10]) { lua_getfield(L, idx, fn[10]); int nup = (int)lua_tointeger(L, -1); lua_pop(L, 1); f->sizeupvalues = nup; if (nup > 0) { f->upvalues = luaM_newvector(L, nup, Upvaldesc); for (int i = 0; i < nup; i++) { f->upvalues[i].name = NULL; f->upvalues[i].instack = 1; f->upvalues[i].idx = (lu_byte)i; } } }
    f->op_map = luaM_newvector(L, NUM_OPCODES, lu_byte);
    for (int i = 0; i < NUM_OPCODES; i++) f->op_map[i] = (lu_byte)i;
    unsigned int r = op_seed;
    for (int i = NUM_OPCODES - 1; i > 0; i--) { r = r * 1103515245 + 12345; int j = (int)((r / 65536) % (i + 1)); lu_byte t = f->op_map[i]; f->op_map[i] = f->op_map[j]; f->op_map[j] = t; }
    lua_pop(L, 1); return f;
}

static int inst_execute(lua_State *L) {
    luaL_checkudata(L, 1, "thomesafe.instance");
    lua_getuservalue(L, 1);
    lua_getfield(L, -1, "cl");
    int narg = lua_gettop(L) - 3;
    lua_insert(L, 2);
    lua_pop(L, 1);
    if (lua_pcall(L, narg, LUA_MULTRET, 0) != LUA_OK) return lua_error(L);
    return lua_gettop(L) - 1; /* Correct for MULTRET */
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
        if (i == 0) { lua_pushglobaltable(L); setobj(L, cl->upvals[i]->v, L->top - 1); lua_pop(L, 1); }
        else setnilvalue(cl->upvals[i]->v);
    }
    VMInstance *inst = (VMInstance *)lua_newuserdata(L, sizeof(VMInstance));
    inst->cl = cl;
    if (luaL_newmetatable(L, "thomesafe.instance")) {
        lua_pushvalue(L, -1); lua_setfield(L, -2, "__index");
        lua_pushcfunction(L, inst_execute); lua_setfield(L, -2, "execute");
    }
    lua_setmetatable(L, -2);
    lua_newtable(L); setclLvalue(L, L->top, cl); luaD_inctop(L);
    lua_setfield(L, -2, "cl"); lua_setuservalue(L, -2);
    return 1;
}

static const struct luaL_Reg thomesafe_lib[] = {
    {"create", thomesafe_create},
    {"protect", thomesafe_protect},
    {NULL, NULL}
};

int luaopen_thomesafe(lua_State *L) {
    luaL_newlib(L, thomesafe_lib);
    return 1;
}
