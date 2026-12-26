/* SPDX-License-Identifier: GPL-3.0-only */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

extern long l15_measure(int);

static PyObject *measure(PyObject *self,PyObject *args)
{
    long value;
    int dense;
    (void)self;
    if(!PyArg_ParseTuple(args,"p",&dense))return NULL;
    value=l15_measure(dense);
    if(value<0){
        PyErr_Format(PyExc_MemoryError,"mapping check %ld",value);
        return NULL;
    }
    return PyLong_FromLong(value);
}

static PyMethodDef methods[]={
    {"measure",measure,METH_VARARGS,"Measure page contents after mremap."},
    {NULL,NULL,0,NULL}
};
static struct PyModuleDef module={
    PyModuleDef_HEAD_INIT,"_l15",NULL,-1,methods,NULL,NULL,NULL,NULL
};

PyMODINIT_FUNC PyInit__l15(void)
{
    return PyModule_Create(&module);
}
