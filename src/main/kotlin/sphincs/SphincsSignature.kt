package org.codeberg.leonardobasso.sphincsplus.sphincs

import org.codeberg.leonardobasso.sphincsplus.fors.FORSElement
import org.codeberg.leonardobasso.sphincsplus.xmss.XMSSSignature

@OptIn(ExperimentalUnsignedTypes::class)
class SphincsSignature(
    val r: UByteArray, val forsSign: MutableList<FORSElement>, val htSign: MutableList<XMSSSignature>
)