// SPDX-License-Identifier: Apache-2.0

//go:build android

package main

/*
#include <jni.h>
#include <stdlib.h>
#include <string.h>

static JavaVM *vm;
static jclass core;
static jmethodID method;

void chimera_init(JNIEnv *env, jclass cls) {
	(*env)->GetJavaVM(env, &vm);
	core = (*env)->NewGlobalRef(env, cls);
	method = (*env)->GetStaticMethodID(env, cls, "fromGo", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
}

char *chimera_text(JNIEnv *env, jstring s) {
	const char *c = (*env)->GetStringUTFChars(env, s, NULL);
	char *out = strdup(c ? c : "");
	if (c) (*env)->ReleaseStringUTFChars(env, s, c);
	return out;
}

jstring chimera_string(JNIEnv *env, const char *s) { return (*env)->NewStringUTF(env, s); }

// chimera_call asks the Java side. The answer is NULL if it failed.
char *chimera_call(const char *what, const char *arg) {
	JNIEnv *env;
	char *out = NULL;
	int attached = 0;
	if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK) {
		if ((*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return NULL;
		attached = 1;
	}
	if ((*env)->PushLocalFrame(env, 8) == 0) {
		jstring w = (*env)->NewStringUTF(env, what), a = (*env)->NewStringUTF(env, arg);
		jstring r = w && a ? (jstring)(*env)->CallStaticObjectMethod(env, core, method, w, a) : NULL;
		if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
		else if (r) out = chimera_text(env, r);
		(*env)->PopLocalFrame(env, NULL);
	}
	if (attached) (*vm)->DetachCurrentThread(vm);
	return out;
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

// askJava calls Core.fromGo.
func askJava(what, arg string) (string, error) {
	w, a := C.CString(what), C.CString(arg)
	defer C.free(unsafe.Pointer(w))
	defer C.free(unsafe.Pointer(a))
	out := C.chimera_call(w, a)
	if out == nil {
		return "", errors.New("Android did not answer")
	}
	defer C.free(unsafe.Pointer(out))
	return C.GoString(out), nil
}
