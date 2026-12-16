package org.codeberg.leonardobasso.sphincsplus.utils.classes

/**
 * Data class for the Nodes used in the stack of XMSS and FORS
 *
 * @see org.codeberg.leonardobasso.sphincsplus.xmss.XMSS
 * @see org.codeberg.leonardobasso.sphincsplus.fors.FORS
 */
@OptIn(ExperimentalUnsignedTypes::class)
class Node(val value: UByteArray, val height: UInt)
